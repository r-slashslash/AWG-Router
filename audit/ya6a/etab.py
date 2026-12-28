"""ВРЕМЕННЫЙ прибор проверки Я, часть 6а: каждое значение маскировки, которое панель принимает, должен принять и сервер — сразу (syncconf, как «Сохранить») и
после перезапуска (setconf на новый интерфейс, как перезагрузка), — и клиент с конфигом панели должен подключиться.
sudo python3 etab.py <код> <папка с awg и amneziawg-go> go|kernel"""
import os, re, subprocess, sys, tempfile, time
CODE, BIN, ENG = sys.argv[1:4]
os.environ.update(DATA_DIR=tempfile.mkdtemp(), DRY_RUN="1", PANEL_PASSWORD="x")
sys.path.insert(0, CODE)
from app import awgserver as A  # noqa: E402
TMP = tempfile.mkdtemp()


def sh(*c, inp=None, t=40):
    try:
        return subprocess.run([str(x) for x in c], capture_output=True, text=True, input=inp, timeout=t)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(c, 99, "", "timeout")


def nx(ns, *c, **k):
    return sh("ip", "netns", "exec", ns, *c, **k)


awg = f"{BIN}/awg"
SK, CK = (sh(awg, "genkey").stdout.strip() for _ in "ab")
SP, CP = (sh(awg, "pubkey", inp=k + "\n").stdout.strip() for k in (SK, CK))
for ns in ("ea", "eb"):
    sh("ip", "netns", "del", ns)
    sh("ip", "netns", "add", ns)
    nx(ns, "ip", "link", "set", "lo", "up")
sh("ip", "link", "add", "ea0", "netns", "ea", "type", "veth", "peer", "name", "eb0", "netns", "eb")
nx("ea", "ip", "addr", "add", "10.99.0.1/24", "dev", "ea0"), nx("eb", "ip", "addr", "add", "10.99.0.2/24", "dev", "eb0")
nx("ea", "ip", "link", "set", "ea0", "up"), nx("eb", "ip", "link", "set", "eb0", "up")
procs = {}


def new_if(ns, dev):
    if dev in procs:
        procs.pop(dev).kill()
    nx(ns, "ip", "link", "del", dev)
    if ENG == "kernel":
        return nx(ns, "ip", "link", "add", dev, "type", "amneziawg")
    s = f"/var/run/amneziawg/{dev}.sock"
    if os.path.exists(s):
        os.unlink(s)
    procs[dev] = subprocess.Popen(["ip", "netns", "exec", ns, f"{BIN}/amneziawg-go", "-f", dev], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        if os.path.exists(s):
            break
        time.sleep(0.03)


def f_(name, text):
    p = f"{TMP}/{name}"
    open(p, "w").write(text)
    return p


BASE = A.generate_params(True)
OLD15 = {"Jc": "5", "Jmin": "10", "Jmax": "50", "S1": "40", "S2": "80", "H1": "1111", "H2": "2222", "H3": "3333", "H4": "4444"}


def confs(params):
    sc = A.new_server(SK, 51820, "10.98.0.0/24", {k: v for k, v in params.items() if v}, amnezia_style=True)
    sc.peers = [A.Peer(CP, "", "10.98.0.2/32")]
    prof = A.ClientProfile("10.99.0.1", 51820, SP, [], 1376, "5")
    c = re.sub(r"^(Address|DNS|MTU) = .*\n", "", A.client_conf(sc, prof, sc.peers[0], CK), flags=re.M)
    return sc.stripped(), re.sub(r"^AllowedIPs = .*$", "AllowedIPs = 0.0.0.0/0", c, flags=re.M)


def up(ns, dev, ip, conf, how="setconf", fresh=True):
    if fresh:
        new_if(ns, dev)
    r = nx(ns, awg, how, dev, conf)
    if fresh:
        nx(ns, "ip", "addr", "add", ip, "dev", dev)
        nx(ns, "ip", "link", "set", dev, "mtu", "1376" if ns == "eb" else "1420", "up")
    return r


def ping(n=5, i=0.3, size=56):
    """→ (дошло, послано, сколько секунд до первого)"""
    r = nx("eb", "ping", "-n", "-c", n, "-i", i, "-W", "1", "-s", size, "10.98.0.1", t=n * i + 15).stdout
    m = re.search(r"(\d+) packets transmitted, (\d+) received", r)
    f = re.search(r"icmp_seq=(\d+)", r)
    return (int(m[2]) if m else 0, n, round((int(f[1]) - 1) * i, 1) if f else None)


K = A.base64.b64encode(os.urandom(32)).decode()
T = [("как сгенерировала панель", {}, 0), ("Jmax пуст", {"Jmax": ""}, 0), ("Jmin пуст", {"Jmin": ""}, 0), ("Jmin = 60, Jmax пуст", {"Jmin": "60", "Jmax": ""}, 0), ("Jc пуст", {"Jc": ""}, 0), ("Jc = 0", {"Jc": "0"}, 0),
     ("Jc = 126, 1280–1280", {"Jc": "126", "Jmin": "1280", "Jmax": "1280"}, 0), ("Jmin = 0, Jmax = 0", {"Jmin": "0", "Jmax": "0"}, 0),
     ("S1 = 11", {"S1": "11"}, 0), ("S2 = 0", {"S2": "0"}, 0), ("S3 пуст", {"S3": ""}, 0), ("S4 = 5", {"S4": "5"}, 0), ("S1–S4 пусты", {"S1": "", "S2": "", "S3": "", "S4": ""}, 0),
     ("S1 = 1200", {"S1": "1200"}, 0), ("S1 = 65000", {"S1": "65000"}, 0), ("S3 = 65000", {"S3": "65000"}, 0), ("S4 = 200", {"S4": "200"}, 0), ("S4 = 1000", {"S4": "1000"}, 0), ("S4 = 1500", {"S4": "1500"}, 0), ("S4 = 65000", {"S4": "65000"}, 0),
     ("размеры ответа и cookie равны (S2 = 12, S3 = 40)", {"S2": "12", "S3": "40"}, 0), ("размеры рукопожатия и cookie равны (S1 = 12, S3 = 96)", {"S1": "12", "S3": "96"}, 0),
     ("H1 пуст", {"H1": ""}, 0), ("H1 пуст, H2 = 1", {"H1": "", "H2": "1"}, 0), ("H2 = 3, H3 пуст", {"H2": "3", "H3": ""}, 0), ("H1–H4 пусты", {"H1": "", "H2": "", "H3": "", "H4": ""}, 0), ("H1 = 0", {"H1": "0"}, 0),
     ("H — диапазоны", {"H1": "5-1000000", "H2": "1000001-2000000", "H3": "2000001-3000000", "H4": "3000001-4294967295"}, 0),
     ("ключ пуст", {"HeaderProtectionKey": ""}, 0), ("ключ из нулей", {"HeaderProtectionKey": "A" * 43 + "="}, 0), ("ключ не канонический", {"HeaderProtectionKey": "A" * 42 + "B="}, 0), ("ключ другой", {"HeaderProtectionKey": K}, 0),
     ("дополнение 0", {"ContentPaddingAddition": "0"}, 0), ("дополнение 500", {"ContentPaddingAddition": "500"}, 0), ("дополнение 65535", {"ContentPaddingAddition": "65535"}, 0), ("дополнение 0-65535", {"ContentPaddingAddition": "0-65535"}, 0),
     ("новое рукопожатие 1", {"RekeyAfterTime": "1"}, 25), ("новое рукопожатие 0-1", {"RekeyAfterTime": "0-1"}, 25), ("сессия 1", {"RejectAfterTime": "1"}, 25), ("сессия 10, рукопожатие 100-120", {"RejectAfterTime": "10"}, 40),
     ("сессия 10 и рукопожатие 5", {"RejectAfterTime": "10", "RekeyAfterTime": "5"}, 40), ("повтор 0-1", {"RekeyTimeout": "0-1"}, 25), ("повтор 60", {"RekeyTimeout": "60"}, 25), ("повтор 65535", {"RekeyTimeout": "65535"}, 25), ("keepalive 0-1", {"KeepaliveTimeout": "0-1"}, 25),
     ("попыток 0", {"MaxHandshakeAttempts": "0"}, 0), ("все шесть — 0", dict.fromkeys(("RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts", "ContentPaddingAddition"), "0"), 25),
     ("хвосты и cookie выключены", {"RandomTrailers": "off", "DisableCookies": "off"}, 0), ("I1–I5 по 1400", {f"I{i}": "<r 1400>" for i in range(1, 6)}, 0), ("I1 пуст", {"I1": ""}, 0), ("I1 = <R 10>", {"I1": "<R 10>"}, 0),
     ("I1 — все теги", {"I1": "<b 0xff><r 3><rc 4><rd 5><t>"}, 0), ("I1 из тысячи тегов", {"I1": "<r 1>" * 1000}, 0), ("I1 — 1400 байт цифрами", {"I1": "<b 0x" + "ab" * 1400 + ">"}, 0),
     ("прежние 1.5", {**dict.fromkeys(BASE, ""), **OLD15}, 0), ("обычный WireGuard — всё пусто", dict.fromkeys(BASE, ""), 0)]
bad = 0
for what, ch, long in T:
    p = {**BASE, **ch}
    try:
        ok = {k: v for k, v in A.validate_params(p).items()}
        panel = "да"
    except A.ServerConfError as e:
        panel, ok = f"нет ({e.msg.key})", p
    base_s, base_c = confs(BASE)
    try:
        s, c = confs(ok)
    except Exception as e:  # noqa: BLE001
        print(f"TAB {ENG}\t{what}\tпанель {panel}\tконфиг не собрался: {e}")
        continue
    side = A.server_side_changed(BASE, {k: v for k, v in ok.items() if v})
    live = "—"
    if not side:                        # «Сохранить» без перезапуска: syncconf на живой сервер
        up("ea", "sv", "10.98.0.1/24", f_("bs", base_s))
        r = up("ea", "sv", "", f_("s", s), "syncconf", fresh=False)
        live = "да" if r.returncode == 0 else "НЕТ: " + r.stderr.strip()[-90:]
    r = up("ea", "sv", "10.98.0.1/24", f_("s", s))
    fresh = "да" if r.returncode == 0 else "НЕТ: " + r.stderr.strip()[-90:]
    rc = up("eb", "cl", "10.98.0.2/24", f_("c", c))
    cli = "да" if rc.returncode == 0 else "НЕТ: " + rc.stderr.strip()[-90:]
    got = ping(12, 0.5) if r.returncode == 0 and rc.returncode == 0 else (0, 0, None)
    big = ping(4, 0.3, 1300)[0] if got[0] else 0
    lng = ping(long * 5, 0.2) if long and got[0] else None
    alive = ENG == "kernel" or procs["sv"].poll() is None
    wrong = panel == "да" and (r.returncode or rc.returncode or not got[0] or big == 0 or live.startswith("НЕТ") or not alive or lng and lng[0] < lng[1] * 0.9)
    bad += bool(wrong)
    print(f"TAB {ENG}\t{'!!' if wrong else '  '} {what}\tпанель {panel}\tсразу {live}\tпосле перезапуска {fresh}\tклиент {cli}\tпинг {got}\tбольшой {big}/4\tдолго {lng}\tпрограмма жива {alive}", flush=True)
for p in procs.values():
    p.kill()
print(f"RESULT TAB {ENG}: {len(T)} наборов, панель приняла, а не работает: {bad}")

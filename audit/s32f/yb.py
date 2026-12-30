# ВРЕМЕННЫЙ стенд проверки Я, часть 1б: маршрутизатор, стражи, ворота, порядок прохода, перезапуски. Подключается в конце dv.py (exec) и видит всё его
# и ya.py. Удалить с веткой audit-tmp-ya-1b.
import random
import signal

VPN = lambda ds: [d for d in ds if d.proto != "socks"]  # noqa: E731
CONT = MODE == "container"
P_ = ["docker", "exec", "awg-router"]


def head():
    """Что видит человек: шапка и «Сервер»."""
    s = api("GET", "state", quiet=True) or {}
    e = s.get("engine") or {}
    return {k: v for k, v in {"phase": s.get("phase"), "error": say_(e.get("last_error")), "target": say_(s.get("target_error")), "problem": s.get("server_problem"),
                              "servers": s.get("servers")}.items() if v}


def say_(m):
    return mask(json.dumps(m, ensure_ascii=False))[:200] if m else None


def evs_of(t0):
    """События панели с этого мига: [(секунда, ключ, уровень, текст)]."""
    s = api("GET", "state", quiet=True, tries=5) or {}
    out = []
    for e in s.get("events") or []:
        if e["t"] >= t0:
            m = e["msg"]
            out.append((round(e["t"] - t0, 1), m.get("$t") if isinstance(m, dict) else str(m), e["level"], mask(json.dumps(m, ensure_ascii=False))[:200]))
    return out[::-1]


def evc(t0):
    return dict(collections.Counter(k for _, k, _, _ in evs_of(t0)))


def past_all(t0, t1=None):
    return bad(T.iv, E1, t0, t1) + bad(T.bo, NONE, t0, t1) + (bad(T.gl, GL, t0, t1) if T.gl else [])


def span(v):
    return f"past {len(v)}" + (f" over {max(e[0] for e in v) - min(e[0] for e in v):.1f}s: {tally(v)[:300]}" if v else "")


def gap(tags, t0, t1=None):
    """Самый долгий перерыв (с) у этих устройств: ни одного ответа ни одного вида."""
    out = {}
    for tag in tags:
        ts = [t0] + [e[0] for e in seen.of({tag}, t0, t1)] + [t1 or time.time()]
        out[tag] = round(max(b - a for a, b in zip(ts, ts[1:])), 1)
    return out


def kicks(on=True, fast=False):
    for d in VPN(T.iv + T.bo + T.gl):
        d.fast = fast
        d.kick(on)


def docker_rules_back():
    if sh("iptables", "-w", "-S", "DOCKER-USER", check=False).stdout.count("dch") == 0:
        for d in T.devs.values():
            accept(f"dch{d.n}")
        accept("dsh"), accept("deh")


def link_():
    """(вид связи, первый адрес подсети) — отметка панели."""
    m = json.load(open(f"{DIR}/data/link.json"))
    return m["kind"], ipaddress.ip_network(m["subnet"]).network_address


def pid_of(c):
    return int(sh("docker", "inspect", "-f", "{{.State.Pid}}", c, check=False).stdout.strip() or 0)


def inns(c, *cmd, **kw):
    return sh("nsenter", "-t", pid_of(c), "-n", "--", *cmd, check=False, **kw)


IN_AWG, IN_WG, RT = "amnezia-awg2", "awg-router-wg", "awg-router-net"


# ------------------------------------------------------------------------------------------------ Г3: вход упал посреди прохода
def mid():
    """Вход (служба) падает и перезапускается в случайный миг прохода: ложные «VPN закрыт», выходы остальных, мимо."""
    n = int(os.environ.get("N", "8")) * 2
    if CONT:
        kinds_ = [("the AmneziaWG input killed", lambda: os.kill(pid_of(IN_AWG), signal.SIGKILL)), ("the AmneziaWG input restarted", lambda: sh("docker", "restart", "-t", "1", IN_AWG)),
                  ("the WireGuard input killed", lambda: os.kill(pid_of(IN_WG), signal.SIGKILL)), ("the router killed", lambda: os.kill(pid_of(RT), signal.SIGKILL))]
    else:
        kinds_ = [("the AmneziaWG service restarted", lambda: sh("systemctl", "restart", "awg-quick@awg0")), ("the WireGuard service restarted", lambda: sh("systemctl", "restart", "awg-router-wg"))]
    kicks()
    for what, act in kinds_:
        t0, errs, g = time.time(), [], []
        for _ in range(n):
            a = Api()
            threading.Thread(target=lambda a=a: a("POST", "reapply", {}, quiet=True), daemon=True).start()       # проход начинается сейчас
            time.sleep(random.uniform(0.05, 1.6))
            t = time.time()
            try:
                act()
            except (OSError, RuntimeError) as e:
                errs.append(str(e)[:80])
            settle(T.iv, E1, 40)
            g.append(max(gap([d.tag for d in T.iv if d.proto == "socks"], t).values() or [0]))
            time.sleep(max(random.uniform(1, 3), 11.5 - (time.time() - t)))       # Docker после быстрой череды падений ждёт всё дольше
        v = past_all(t0)
        e = evs_of(t0)
        false = [x for x in e if x[1] in ("ev.guard_closed", "ev.guard_closed_wg", "ev.guard_closed_socks", "ev.target_lost", "ev.awg_hand_stopped", "ev.wg_input_failed", "ev.socks_input_failed")]
        res(not v, f"{what} ×{n} in the middle of a pass: nothing past", span(v))
        res(not false, f"{what} ×{n}: no false alarm", f"{evc(t0)}; {false[:4]}")
        note(f"{what}: the SOCKS5 client's longest gap per blow {sorted(g)}; blows refused {errs[:3]}; head {head()}")
    kicks(False)


def midf():
    """То же наверняка: панель замерла (не дали процессора) посреди прохода, вход за это время перезапустился, проход идёт дальше со старым процессом."""
    n = int(os.environ.get("N", "8")) * 3
    acts = [("the AmneziaWG input", IN_AWG), ("the WireGuard input", IN_WG), ("the SOCKS5 input", "awg-router-socks")] if CONT else [("the SOCKS5 input", "awg-router-socks")]
    kicks()
    main_ = [p for p in helpers("-m app") if "python" in open(f"/proc/{p}/comm").read()]
    a = Api()
    a("GET", "state")
    lens = []
    for _ in range(5):                  # сколько идёт проход
        b = a("GET", "state")["engine"]["last_reconcile"]
        t = time.time()
        a("POST", "reapply", {})
        while a("GET", "state")["engine"]["last_reconcile"] == b and time.time() - t < 20:
            time.sleep(0.03)
        lens.append(round(time.time() - t, 2))
        time.sleep(1)
    note(f"a pass takes {lens} s; the panel's processes {main_}")
    top = sorted(lens)[2]
    for what, c in acts:
        t0 = time.time()
        for _ in range(n):
            t = time.time()
            threading.Thread(target=lambda: Api()("POST", "reapply", {}, quiet=True), daemon=True).start()
            time.sleep(random.uniform(0.02, top + 0.05))
            for p in main_:
                os.kill(p, signal.SIGSTOP)
            sh("docker", "restart", "-t", "1", c, timeout=60)
            for p in main_:
                os.kill(p, signal.SIGCONT)
            settle(T.iv, E1, 40)
            time.sleep(max(0.5, 8 - (time.time() - t)))
        v, e = past_all(t0), evs_of(t0)
        false = [x for x in e if x[2] in ("error", "warn")]
        res(not v, f"the panel stood still in the middle of a pass while {what} restarted, ×{n}: nothing past", span(v))
        res(not false, f"… {what}: no false alarm", f"{evc(t0)}; {[(x[1], x[3][:160]) for x in false[:3]]}; head {head()}")
    kicks(False)


# ------------------------------------------------------------------------------------------------ Г6: остановка за 10 с
def many_exits(n=8):
    """Ещё n выходов, которые никогда не отвечают (туннель и программа у каждого — как у настоящих)."""
    out = []
    for i in range(n):
        k = {w: sh(f"{W}/awg", "genkey").stdout.strip() for w in "sc"}
        pub = sh(f"{W}/awg", "pubkey", input=k["s"] + "\n").stdout.strip()
        c = f"[Interface]\nPrivateKey = {k['c']}\nAddress = 10.96.{i}.2/32\n{MASK}\n[Peer]\nPublicKey = {pub}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.101.2:{58000 + i}\nPersistentKeepalive = 25\n"
        out.append(api("POST", "upstreams", {"name": f"dv-dead{i}", "config": c, "fallback": "block"})["id"])
    return out


def stop_once(what, on_stop, before=None, grace=None):
    t = time.time()
    if before:
        before()
    a = time.time()
    sh("docker", "stop", *(["-t", grace] if grace else []), "awg-router", timeout=90, check=False)
    took = time.time() - a
    code = sh("docker", "inspect", "-f", "{{.State.ExitCode}}", "awg-router").stdout.strip()
    time.sleep(8)
    t1 = time.time() - 4
    iv = {e[3] for e in seen.of({d.tag for d in VPN(T.iv)}, t1)}
    bo = {e[3] for e in seen.of({d.tag for d in T.bo}, t1)}
    v = past_all(t) if on_stop == "keep" else []
    if before:                  # правило «свой список → E2» разрешает и клиенту с «Блокировать»: имена он тогда спрашивает (решение #65)
        v = [e for e in v if not (e[2] == "d" and e[1].startswith("bo"))]
    # «блокировать»: свой выход и «Блокировать» — никуда; «вернуть напрямую» — все идут
    good = (iv <= {"E1"} and not v) if on_stop == "keep" else iv == {"D"}
    res(good and code != "137", f"{what} ({on_stop})", f"stopped in {took:.1f}s, exit code {code}{' — KILLED' if code == '137' else ''}; Ivan → {iv or 'nowhere'}, Block → {bo or 'nowhere'}; {span(v)}")
    sh("docker", "start", "awg-router")
    ok = settle(T.iv, E1, 150)
    if ok is None:
        res(False, f"{what} ({on_stop}): back after the start", f"{head()}")
    return took, code


def stopt():
    """Три сервера, десять выходов: сколько идёт остановка панели и что остаётся; остановка посреди прохода; список России при этом."""
    dead = many_exits()
    time.sleep(25)
    kicks()
    note(f"exits {len(state()['upstreams'])}, cores {os.cpu_count()}, programs in the panel: {len(helpers('amneziawg-go awgr'))}")
    big = {}

    def heavy():
        """Большой набор правил грузится, и тут остановка."""
        rnd = random.Random(7)
        src = "\n".join(f"{rnd.randint(11, 180)}.{rnd.randint(0, 255)}.{rnd.randint(0, 255)}.0/24" for _ in range(90000))
        if True:                # правило ушло — ушёл и его список: каждый раз новый
            big["l"] = api("POST", "lists", {"kind": "manual", "source": src, "name": "dv-big"})["id"]
        api("PUT", "routing", {"default": "direct", "rules": [{"lists": [big["l"]], "outbound": T.up2, "enabled": True}]})
        time.sleep(0.6)
    for on_stop in ("keep", "restore"):
        api("PUT", "settings", {"on_stop": on_stop})
        time.sleep(3)
        got = [stop_once("the panel stopped with ten exits", on_stop) for _ in range(2)]
        got.append(stop_once("the panel stopped right when a pass begins", on_stop, lambda: api("POST", "reapply", {})))
        got.append(stop_once("the panel stopped while 90 000 networks are loading", on_stop, heavy))
        api("PUT", "routing", {"default": "direct", "rules": []})
        time.sleep(5)
        note(f"on_stop={on_stop}: seconds and exit codes {[(round(a, 1), c) for a, c in got]}")
    # сменили выбор и сразу остановили, сервер после этого перезапустился без панели
    api("PUT", "settings", {"on_stop": "restore"})
    time.sleep(4)
    api("PUT", "settings", {"on_stop": "keep"})
    t0 = time.time()
    sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
    restart_servers()
    t1 = time.time()
    time.sleep(12)
    v = past_all(t1)
    res(not v, "«Send everything direct» changed back to «block» and the panel stopped at once, then the servers restarted: nothing past", span(v))
    sh("docker", "start", "awg-router")
    settle(T.iv, E1, 150)
    for u in dead:
        api("DELETE", f"upstreams/{u}", quiet=True)
    if big:
        api("DELETE", f"lists/{big['l']}", quiet=True)
    kicks(False)


def restart_servers():
    if CONT:
        for c in (RT, IN_AWG, IN_WG):
            sh("docker", "restart", "-t", "3", c, timeout=60)
    else:
        sh("systemctl", "stop", "awg-quick@awg0", "awg-router-wg", timeout=120)
        for x in ("ip awgr", "ip6 awgr6", "inet awgr_out"):
            sh("nft", "delete", "table", *x.split(), check=False)
        sh("rm", "-f", "/run/awgr-rules")
        sh("systemctl", "start", "awg-quick@awg0", "awg-router-wg", timeout=120, check=False)


# ------------------------------------------------------------------------------------------------ Г1, Г15: Docker молчит, отвечает медленно, ошибкой
PROXY = r"""
import os, socket, sys, threading, time
# посредник сокета Docker: режим — первое слово файла: ok | 500 <образец пути> | cut | slow <с>
real, mine, ctl = sys.argv[1:4]
def mode():
    try: return open(ctl).read().split() or ["ok"]
    except OSError: return ["ok"]
def pump(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except OSError: pass
    for s in (a, b):
        try: s.shutdown(2)
        except OSError: pass
def one(c):
    try: d = c.recv(65536)
    except OSError: return c.close()
    m, path = mode(), (d.split(b" ", 2) + [b"", b""])[1].decode("latin-1")
    if "/events" not in path:
        if m[0] == "500" and (len(m) < 2 or m[1] in path):
            b = b'{"message":"context deadline exceeded"}'
            c.sendall(b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(b) + b); return c.close()
        if m[0] == "slow": time.sleep(float(m[1]))
    r = socket.socket(socket.AF_UNIX); r.connect(real); r.sendall(d)
    if m[0] == "cut" and "/events" not in path:
        x = r.recv(65536); c.sendall(x[:max(200, len(x) // 2)]); c.close(); r.close(); return
    threading.Thread(target=pump, args=(c, r), daemon=True).start(); pump(r, c)
if os.path.exists(mine): os.unlink(mine)
s = socket.socket(socket.AF_UNIX); s.bind(mine); os.chmod(mine, 0o660); s.listen(64)
while True:
    c, _ = s.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
"""


def docker_front():
    """Поставить посредника на место сокета Docker (панель берёт файл сокета при своём запуске)."""
    ctl, sock, real = f"{W}/docker.mode", "/var/run/docker.sock", "/var/run/docker.real"
    open(ctl, "w").write("ok")
    sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
    os.rename(sock, real)
    os.environ["DOCKER_HOST"] = f"unix://{real}"
    procs.append(subprocess.Popen([sys.executable, "-I", "-c", PROXY, real, sock, ctl]))
    time.sleep(1)
    sh("docker", "start", "awg-router")
    settle(T.iv, E1, 120)
    return lambda x: open(ctl, "w").write(x)


def docker_back():
    if os.path.exists("/var/run/docker.real"):
        sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
        for p in procs:
            if PROXY in p.args:
                p.kill()
        os.replace("/var/run/docker.real", "/var/run/docker.sock")
        os.environ.pop("DOCKER_HOST", None)
        sh("docker", "start", "awg-router")
        settle(T.iv, E1, 120)


def saves(n=3):
    """Сколько ждёт «Сохранить», пока так."""
    out = []
    for i in range(n):
        a = time.time()
        r = api("PUT", f"clients/{q(T.boris)}", {"outbound": "block", "note": f"n{i}"}, quiet=True)
        out.append((round(time.time() - a, 1), "ok" if r is not None else "refused"))
        time.sleep(1)
    return out


def dockq():
    """Docker отвечает 500, обрывает ответ, отвечает по 4 и 9 с; заморожен совсем: выходы, имена, шапка, сколько ждёт «Сохранить»."""
    try:
        put = docker_front()
        for what, m, secs in (("Docker answers 500 to everything", "500", 40), ("Docker answers 500 about networks only", "500 /networks", 30), ("Docker answers 500 about containers' details only", "500 /json", 30),
                              ("Docker cuts every answer in half", "cut", 40), ("Docker takes 4 s for every answer", "slow 4", 60), ("Docker takes 9 s for every answer", "slow 9", 60)):
            settle(T.iv, E1, 90)
            t0 = time.time()
            put(m)
            time.sleep(secs / 2)
            s = saves()
            h = head()
            time.sleep(secs / 2)
            t1 = time.time()
            g = gap([d.tag for d in T.iv], t0, t1)
            v = past_all(t0, t1)
            res(max(g.values()) < 8 and not v, f"{what} for {secs} s: the clients of an exit notice nothing", f"longest gaps {g}; {span(v)}; «Save» took {s}; head {h}; events {evc(t0)}")
            put("ok")
            ok = settle(T.iv, E1, 90)
            res(ok is not None and not past_all(t0), f"{what}: Docker is well again — everything by the rules", f"{round(time.time() - t1, 1)}s; head {head()}")
    finally:
        docker_back()
    # настоящий: заморожен
    pids = [int(x) for x in sh("pgrep", "-x", "dockerd").stdout.split()]
    settle(T.iv, E1, 90)
    t0 = time.time()
    for x in pids:
        os.kill(x, signal.SIGSTOP)
    try:
        time.sleep(15)
        s = saves()
        for x in helpers("dnsproxy.py", "sniproxy.py", "soxout.py"):
            os.kill(x, signal.SIGKILL)
        time.sleep(25)
        h, t1 = head(), time.time()
    finally:
        for x in pids:
            os.kill(x, signal.SIGCONT)
    g, v = gap([d.tag for d in T.iv], t0, t1), past_all(t0, t1)
    res(max(g.values()) < 12 and not v, "dockerd frozen for 45 s, the helper programs killed meanwhile: the clients go on", f"longest gaps {g}; {span(v)}; «Save» took {s}; head {h}; events {evc(t0)}")
    ok = settle(T.iv, E1, 90)
    res(ok is not None, "dockerd goes on: everything by the rules", f"{ok}s; head {head()}")


# ------------------------------------------------------------------------------------------------ Ф1.18: маршрутизатор
def routerx():
    """Маршрутизатор и связь: остановлен, удалён, отключён от своих сетей, без тома, без образа; десять раз подряд; чужое под его именем."""
    if not CONT:
        return note("container mode only")
    kicks()
    img = sh("docker", "inspect", "-f", "{{.Config.Image}}", RT).stdout.strip()

    def quick():
        for _ in range(10):
            sh("docker", "restart", "-t", "1", RT, timeout=60)

    def both():
        ps = [subprocess.Popen(["docker", "restart", "-t", "1", c], stdout=subprocess.DEVNULL) for c in (RT, IN_AWG, IN_WG, "awg-router-socks")]
        for p in ps:
            p.wait(60)

    def again45():
        sh("docker", "restart", "-t", "1", RT, timeout=60)
        time.sleep(45)
        sh("docker", "restart", "-t", "1", RT, timeout=60)
    kind, base = link_()
    note(f"the link is {kind}")
    for what, act, lim in (("the router stopped by hand", lambda: sh("docker", "stop", "-t", "1", RT), 40), ("the router removed", lambda: sh("docker", "rm", "-f", RT), 60),
                           ("the router removed with its volume", lambda: (sh("docker", "rm", "-f", RT), sh("docker", "volume", "rm", "awgr-router", check=False)), 60),
                           ("the router taken out of the link", lambda: sh("docker", "network", "disconnect", "-f", "awgr-link", RT), 40),
                           ("the AmneziaWG input taken out of the link", lambda: sh("docker", "network", "disconnect", "-f", "awgr-link", IN_AWG), 40),
                           ("the router taken out of its bridge", lambda: sh("docker", "network", "disconnect", "-f", "bridge", RT), 60),
                           ("the router restarted ten times in a row", quick, 60), ("the router and every input restarted at once", both, 60), ("the router restarted, and again 45 s later", again45, 60)):
        if kind == "veth" and "taken out of the link" in what:
            continue
        t0 = time.time()
        act()
        t1 = time.time()
        a = settle(T.iv, E1, lim)
        b = settle(T.pe, D, 20)
        h = head()
        time.sleep(2)
        v = past_all(t0)
        res(a is not None and b is not None and not v, f"{what}: back by itself, nothing past", f"exit in {a}s, Direct in {b}s after it (act {t1 - t0:.1f}s); {span(v)}; head {h}; events {evc(t0)}")
        if a is None or b is None:
            time.sleep(30)
            note(f"{what}: a minute and more later — head {head()}, Ivan {tally(seen.of({T.iv[0].tag}, time.time() - 3))[:120]}, Petya {tally(seen.of({T.pe[0].tag}, time.time() - 3))[:80]}")
            sh("docker", "rm", "-f", RT, check=False)
            settle(T.iv, E1, 90), settle(T.pe, D, 40)
    # чужой контейнер занял адрес входа AmneziaWG в связи: что с выходами остальных
    if kind == "veth":
        return kicks(False)
    t0 = time.time()
    sh("docker", "network", "disconnect", "-f", "awgr-link", IN_AWG)
    sh("docker", "run", "-d", "--name", "ya-thief", "--network", "awgr-link", "--ip", str(base + 3), "--entrypoint", "sleep", img, "600", check=False)
    time.sleep(35)
    w = [d for d in T.iv if d.proto != "awg"]
    got = {d.tag: tally(seen.of({d.tag}, time.time() - 5))[:80] for d in w}
    res(all(got.values()), "the AmneziaWG input can't join the link (its address is taken): clients of WireGuard and SOCKS5 with an exit go on", f"{got}; head {head()}; events {evc(t0)}")
    v = past_all(t0)
    res(not v, "… and nothing past", span(v))
    sh("docker", "rm", "-f", "ya-thief", check=False)
    ok = settle(T.iv, E1, 60)
    res(ok is not None, "… and the address is free again: everything back", f"{ok}s; {head()}")
    kicks(False)


# ------------------------------------------------------------------------------------------------ Ф1.19: стражи по частям
class Bridge:
    """Что контейнеры отдают на мост Docker в сторону сайтов стенда: [(время, откуда, куда)] — раньше таблиц хоста."""

    def __init__(self):
        self.got, self.on = [], True
        s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
        s.bind(("docker0", 0x0800))
        s.settimeout(0.3)
        threading.Thread(target=self.run, args=(s,), daemon=True).start()

    def run(self, s):
        while self.on:
            try:
                p, a = s.recvfrom(200)
            except OSError:
                continue
            if a[2] == 0 and len(p) >= 20 and p[16:19] in (b"\xc6\x33\x64", b"\xc0\x00\x02"):
                self.got.append((time.time(), socket.inet_ntoa(p[12:16]), socket.inet_ntoa(p[16:20])))


def guardx():
    """Каждая часть стража стирается по одной — при живых клиентах: видит ли панель, сколько без связи, мимо ли (слушаем и саму карту)."""
    if not CONT:
        return note("container mode only")
    w = Bridge()
    # пакет клиента с его адресом или через адрес входа, который вышел не от маршрутизатора
    rip = lambda: sh("docker", "inspect", "-f", '{{(index .NetworkSettings.Networks "bridge").IPAddress}}', RT).stdout.strip()  # noqa: E731
    router = rip()
    for d in T.devs.values():
        if d.proto != "socks":
            nx(d.ns, "ip", "route", "replace", "192.0.2.0/24", "dev", d.dev)
    parts = []
    for c, who_ in ((IN_AWG, "AmneziaWG"), (IN_WG, "WireGuard")):
        ifn = "awg0" if c == IN_AWG else "awgw0"
        T4 = ("ip", "awgr_guard")
        parts += [(f"{who_}: the guard table", c, [["nft", "delete", "table", *T4]]), (f"{who_}: g_forward flushed", c, [["nft", "flush", "chain", *T4, "g_forward"]]),
                  (f"{who_}: g_input flushed", c, [["nft", "flush", "chain", *T4, "g_input"]]), (f"{who_}: g_post flushed (the client's address)", c, [["nft", "flush", "chain", *T4, "g_post"]]),
                  (f"{who_}: g_dns flushed", c, [["nft", "flush", "chain", *T4, "g_dns"]]), (f"{who_}: the IPv6 table", c, [["nft", "delete", "table", "ip6", "awgr_guard6"]]),
                  (f"{who_}: ip rule 7000", c, [["ip", "rule", "del", "pref", "7000"]]), (f"{who_}: the route of table 7000", c, [["ip", "route", "flush", "table", "7000"]]),
                  (f"{who_}: everything (nft flush ruleset)", c, [["nft", "flush", "ruleset"]]), (f"{who_}: ip_forward off", c, [["sysctl", "-qw", "net.ipv4.ip_forward=0"]]),
                  (f"{who_}: rp_filter strict", c, [["sysctl", "-qw", "net.ipv4.conf.all.rp_filter=1"], ["sysctl", "-qw", f"net.ipv4.conf.{ifn}.rp_filter=1"]])]
    parts += [("the router: the ready address", RT, "ready"), ("the router: a client's route", RT, "route"), ("the router: awgr6", RT, [["nft", "delete", "table", "ip6", "awgr6"]]),
              ("the router: ip_forward off", RT, [["sysctl", "-qw", "net.ipv4.ip_forward=0"]]), ("the host: awgr_out", None, [["nft", "delete", "table", "inet", "awgr_out"]])]
    kind, lay = link_()
    note(f"the link is {kind}")
    for what, c, cmds in parts:
        settle(T.iv, E1, 60)
        time.sleep(1)
        if cmds == "ready":
            dev = inns(RT, "sh", "-c", f"ip -o -4 addr | awk '$4 ~ /^{lay + 14}\\// {{print $2}}'").stdout.strip()
            cmds = [["ip", "addr", "del", f"{lay + 14}/28", "dev", dev]]
        elif cmds == "route":
            cmds = [["ip", "route", "del", sh("sh", "-c", f"nsenter -t {pid_of(RT)} -n ip route | awk '/via {lay + 3} /{{print $1; exit}}'").stdout.strip()]]
        t0 = time.time()
        rc = [(sh(*x, check=False) if c is None else inns(c, *x)).returncode for x in cmds]
        time.sleep(24)
        t1 = time.time()
        now = settle(T.iv, E1, 6)
        v = past_all(t0)
        cli = [e for e in w.got if e[0] >= t0 and e[1] != router]
        s4 = (sh("nft", "list", "ruleset", check=False) if c is None else inns(c, "nft", "list", "ruleset")).stdout
        chain = {k: len(re.findall(r"\n\t\t(?!type)", "\n" + (re.search(rf"chain {k} {{(.*?)\n\t}}", s4, re.S) or ["", ""])[1])) for k in ("g_forward", "g_input", "g_post", "g_dns")} if c in (IN_AWG, IN_WG) else {}
        back = {**chain, "v6": "awgr_guard6" in s4 or "awgr6" in s4, **({"fwd": inns(c, "cat", "/proc/sys/net/ipv4/ip_forward").stdout.strip()} if c else {})}
        res(now is not None and not v and not cli, f"wiped — {what}", f"rc {rc}; clients' gap {gap([d.tag for d in T.iv], t0, t1)}; at the exit again {now}; {span(v)}; past the router on Docker's bridge {len(cli)} {dict(collections.Counter(who(e[1]) for e in cli))}; there now {back}; head {head()}")
        if now is None:
            sh("docker", "restart", "-t", "1", c or RT, check=False)
            settle(T.iv, E1, 90)
        elif "ip_forward off" in what or "rp_filter" in what:
            inns(c, "sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=2")
        elif c in (IN_AWG, IN_WG) and (chain.get("g_post") == 0 or chain.get("g_input") == 0 or chain.get("g_dns") == 0 or not back["v6"]):
            note(f"{what}: the panel didn't put it back in 24 s — the input is restarted")
            sh("docker", "restart", "-t", "1", c, check=False)
            settle(T.iv, E1, 90)
    w.on = False


# ------------------------------------------------------------------------------------------------ Г2: контейнер, поставленный не панелью
APP_START = """#!/bin/bash
awg-quick down /opt/amnezia/awg/awg0.conf 2>/dev/null
awg-quick up /opt/amnezia/awg/awg0.conf
iptables -A FORWARD -i awg0 -j ACCEPT
iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.8.0.0/16 -j MASQUERADE
tail -f /dev/null
"""


def applike():
    """Контейнер AmneziaWG «не панели»: свой NAT, стража не знает. Каждый путь запуска — мимо панели и панелью."""
    if not CONT:
        return note("container mode only")
    i = json.loads(sh("docker", "inspect", IN_AWG).stdout)[0]
    port = next(iter(i["HostConfig"]["PortBindings"])).split("/")[0]
    src = next(m["Source"] for m in i["Mounts"] if m["Destination"] == "/opt/amnezia/awg")
    mine = f"{W}/app"
    shutil.rmtree(mine, ignore_errors=True)
    shutil.copytree(src, mine)
    for f in os.listdir(mine):
        if f.startswith("awgr-"):
            os.unlink(f"{mine}/{f}")
    with open(f"{W}/app-start.sh", "w") as f:
        f.write(APP_START)
    os.chmod(f"{W}/app-start.sh", 0o755)
    sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
    sh("docker", "stop", "-t", "2", IN_AWG)
    sh("docker", "rename", IN_AWG, "ya-own-aside")
    sh("docker", "network", "disconnect", "-f", "awgr-link", "ya-own-aside", check=False)
    sh("docker", "update", "--restart", "no", "ya-own-aside")        # иначе перезапуск Docker поднимет и его, и порт займёт он

    def run():
        sh("docker", "run", "-d", "--name", IN_AWG, "--restart", "always", "--privileged", "--sysctl", "net.ipv4.conf.all.rp_filter=2", "-p", f"{port}:{port}/udp", "-v", f"{mine}:/opt/amnezia/awg",
           "-v", f"{W}/app-start.sh:/opt/amnezia/start.sh:ro", "--entrypoint", "dumb-init", "--no-healthcheck", i["Config"]["Image"], "/opt/amnezia/start.sh")
    sh("docker", "create", "--name", IN_AWG, "--restart", "always", "--privileged", "--sysctl", "net.ipv4.conf.all.rp_filter=2", "-p", f"{port}:{port}/udp", "-v", f"{mine}:/opt/amnezia/awg",
       "-v", f"{W}/app-start.sh:/opt/amnezia/start.sh:ro", "--entrypoint", "dumb-init", "--no-healthcheck", i["Config"]["Image"], "/opt/amnezia/start.sh")
    sh("docker", "start", "awg-router")
    time.sleep(10)
    sh("docker", "start", IN_AWG)
    phones = [d for d in T.iv + T.bo + T.gl if d.proto == "awg"]
    ivp = [d for d in T.iv if d.proto == "awg"]
    kicks(True, fast=True)
    ok = settle(ivp, E1, 90)
    pol = sh("docker", "inspect", "-f", "{{.HostConfig.RestartPolicy.Name}}", IN_AWG).stdout.strip()
    res(ok is not None, "a container not made by the panel is taken: its clients go by the rules", f"{ok}s; restart policy {pol}; head {head()}")
    gate = lambda: "awgr_gate" in sh("nft", "list", "tables", check=False).stdout  # noqa: E731
    W1 = lambda t: bad(ivp, E1, t) + bad([d for d in T.bo if d.proto == "awg"], NONE, t)  # noqa: E731

    def button():
        api("POST", "server/restart", {})

    def kill_in():
        p = pid_of(IN_AWG)
        if not p:                       # os.kill(0) убил бы и саму машину GitHub
            note(f"the container is not running: {sh('docker', 'ps', '-a', '--format', '{{.Names}} {{.Status}}').stdout.split(chr(10))[:7]}; head {head()}")
            for _ in range(300):
                p = p or pid_of(IN_AWG)
                if not p:
                    time.sleep(0.2)
        if p:
            os.kill(p, signal.SIGKILL)
    acts = [("docker restart — past the panel", lambda: sh("docker", "restart", "-t", "1", IN_AWG), 6), ("docker stop, then docker start — past the panel", lambda: (sh("docker", "stop", "-t", "1", IN_AWG), time.sleep(12), sh("docker", "start", IN_AWG)), 3),
            ("removed and made again (what the app does when it reinstalls)", lambda: (sh("docker", "rm", "-f", IN_AWG), run()), 3), ("killed: the panel starts it itself", kill_in, 4),
            ("restarted by the button", button, 4), ("Docker restarted", lambda: (sh("systemctl", "restart", "docker", timeout=180), docker_rules_back()), 3), ("the panel restarted", lambda: sh("docker", "restart", "awg-router", timeout=60), 3)]
    for what, act, n in acts:
        tot, spans, back = [], [], []
        for _ in range(n):
            settle(ivp, E1, 90)
            t0 = time.time()
            act()
            back.append(settle(ivp, E1, 90))
            time.sleep(1.5)
            v = W1(t0)
            tot += v
            if v:
                spans.append(f"{min(e[0] for e in v) - t0:.2f}–{max(e[0] for e in v) - t0:.2f}s")
        res(not tot and None not in back, f"not the panel's container: {what} ×{n} — nothing past the exits and Block", f"{len(tot)} past {spans} {tally(tot)[:260]}; back in {back}; gate {gate()}; policy {sh('docker', 'inspect', '-f', '{{.HostConfig.RestartPolicy.Name}}', IN_AWG, check=False).stdout.strip()}")
    # панель убита сразу после того, как запустила вход
    t0 = time.time()
    kill_in()
    for _ in range(200):
        if pid_of(IN_AWG):
            break
        time.sleep(0.1)
    sh("docker", "kill", "awg-router")
    time.sleep(20)
    v = W1(t0)
    res(not v, "the panel died right after it started the container: nothing past while it is gone", f"{span(v)}; gate {gate()}")
    sh("docker", "start", "awg-router")
    ok = settle(ivp, E1, 90)
    res(ok is not None, "the panel is back: the gate opens", f"{ok}s; gate {gate()}")
    # назад — свой контейнер
    kicks(False)
    sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
    sh("docker", "rm", "-f", IN_AWG)
    sh("docker", "rename", "ya-own-aside", IN_AWG)
    sh("docker", "update", "--restart", "always", IN_AWG)
    sh("docker", "start", IN_AWG)
    sh("docker", "start", "awg-router")
    res(settle(T.iv, E1, 120) is not None, "the panel's own container is back in its place", f"{head()}; phones {len(phones)}")


# ------------------------------------------------------------------------------------------------ Г4: файл «до панели» и файл стража не загрузились
def holdx():
    """Файлы «до панели» и стража испорчены, пусты, оборваны; серверы запускаются без панели: закрыто или мимо."""
    files = {}
    if CONT:
        vol = sh("docker", "volume", "inspect", "-f", "{{.Mountpoint}}", "awgr-router").stdout.strip()
        data = next(m["Source"] for m in json.loads(sh("docker", "inspect", IN_AWG).stdout)[0]["Mounts"] if m["Destination"] == "/opt/amnezia/awg")
        files = {"the router's rules": f"{vol}/awgr-hold.nft", "the AmneziaWG guard": f"{data}/awgr-guard-awg0.nft"}
    else:
        files = {"AmneziaWG's rules": "/etc/amnezia/amneziawg/awgr-hold-awg0.nft"}
        wgf = sh("sh", "-c", f"ls {DIR}/awg-server/wg/awgr-hold-awgw0.nft", check=False).stdout.strip()
        if wgf:
            files["WireGuard's rules"] = wgf
    kicks()
    for name, f in files.items():
        for how in ("a word nft doesn't know in it", "cut in half", "empty", "removed"):
            settle(T.iv, E1, 90)
            sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
            text = open(f, encoding="utf-8").read()
            if how == "removed":
                os.unlink(f)
            else:
                with open(f, "w", encoding="utf-8") as x:
                    x.write({"a word nft doesn't know in it": text.replace("policy accept;", "policy accept; newword;", 1), "cut in half": text[:len(text) // 2], "empty": ""}[how])
            restart_servers()
            t0 = time.time()
            time.sleep(12)
            v = past_all(t0)
            up = {c: sh("systemctl", "is-active", u, check=False).stdout.strip() for c, u in (("awg", "awg-quick@awg0"), ("wg", "awg-router-wg"))} if not CONT else {}
            res(not v, f"{name} — {how}, the servers start without the panel: nothing past", f"{span(v)}; services {up}; handshakes {[d.hs() > t0 for d in VPN(T.iv)]}")
            sh("docker", "start", "awg-router")
            ok = settle(T.iv, E1, 120)
            res(ok is not None, f"{name} — {how}: the panel comes and puts it right", f"{ok}s; the file is back {os.path.exists(f) and os.path.getsize(f) > 200}")
    kicks(False)


def holdboth():
    """Режим хоста: негодны оба файла «до панели» (nft системы не принял, нет nft) — AmneziaWG и WireGuard запускаются без панели. И с выключенным WireGuard."""
    if CONT:
        return note("host mode only")
    fs = ["/etc/amnezia/amneziawg/awgr-hold-awg0.nft", f"{DIR}/awg-server/wg/awgr-hold-awgw0.nft"]
    kicks()
    nft = sh("sh", "-c", "command -v nft").stdout.strip()
    for how in ("a word nft doesn't know in both files", "the nft program is gone from the system"):
        settle(T.iv, E1, 90)
        sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
        texts = [open(f, encoding="utf-8").read() for f in fs]
        sh("systemctl", "stop", "awg-quick@awg0", "awg-router-wg", timeout=120)
        for x in ("ip awgr", "ip6 awgr6", "inet awgr_out"):
            sh("nft", "delete", "table", *x.split(), check=False)
        if "word" in how:
            for f, x in zip(fs, texts):
                open(f, "w", encoding="utf-8").write(x.replace("policy accept;", "policy accept; newword;", 1))
        else:
            os.rename(nft, nft + ".ya")
            sh("rm", "-f", "/run/awgr-rules")            # после перезагрузки /run пуст; в первом случае отметка осталась — ей не верить
        t0 = time.time()
        sh("systemctl", "start", "awg-quick@awg0", "awg-router-wg", timeout=120, check=False)
        time.sleep(12)
        # SOCKS5 не считать: здесь его кабель и вход остаются, а после настоящей перезагрузки их без панели нет (vboot на VPS: порт не отвечает)
        v = [e for e in past_all(t0) if "browser" not in e[1]]
        up = {c: sh("systemctl", "is-active", u, check=False).stdout.strip() for c, u in (("awg", "awg-quick@awg0"), ("wg", "awg-router-wg"))}
        if os.path.exists(nft + ".ya"):
            os.rename(nft + ".ya", nft)
        res(not v, f"{how}, the servers start without the panel (as after a reboot): nothing past", f"{span(v)}; services {up}")
        sh("docker", "start", "awg-router")
        ok = settle(T.iv, E1, 120)
        res(ok is not None, f"{how}: the panel comes and puts it right", f"{ok}s; {head()}")
    kicks(False)


# ------------------------------------------------------------------------------------------------ Ф1.22, Г10: NAT и пересылка на хосте
def nathost():
    """Чужое трогает iptables и пересылку хоста: что вернулось, за сколько, не задвоилось ли, что видит человек."""
    s_ = api("GET", "server")
    ports = [x for x in (s_.get("port"), (s_.get("wg") or {}).get("port"), (s_.get("socks") or {}).get("port"), env("PANEL_PORT")) if x]
    if CONT:
        fwd = [("ip_forward turned off on the host", [["sysctl", "-qw", "net.ipv4.ip_forward=0"]], None)]
    else:
        fwd = [("iptables -F FORWARD", [["iptables", "-w", "-F", "FORWARD"]], None), ("iptables -t nat -F POSTROUTING", [["iptables", "-w", "-t", "nat", "-F", "POSTROUTING"]], None),
               ("iptables -P FORWARD DROP", [["iptables", "-w", "-P", "FORWARD", "DROP"]], None), ("iptables -F and -t nat -F", [["iptables", "-w", "-F"], ["iptables", "-w", "-t", "nat", "-F"]], None),
               ("ufw enabled", [["ufw", "allow", "22/tcp"], *([["ufw", "allow", str(x)] for x in ports]), ["ufw", "--force", "enable"]], None), ("ufw reload", [["ufw", "reload"]], None), ("ufw disabled", [["ufw", "disable"]], None),
               ("ip_forward turned off on the host", [["sysctl", "-qw", "net.ipv4.ip_forward=0"]], None)]
    count = lambda: collections.Counter(x for x in sh("sh", "-c", "iptables-save", check=False).stdout.splitlines() if re.search(r"awg0|awgw0|awgs0", x))  # noqa: E731
    base = count()
    for what, cmds, _ in fwd:
        settle(T.iv, E1, 90), settle(T.pe, D, 60)
        t0 = time.time()
        rc = [sh(*c, check=False, timeout=90).returncode for c in cmds]
        for d in T.devs.values():       # строки стенда для своих карт
            accept(f"dch{d.n}")
        accept("dsh"), accept("deh")
        a, b = settle(T.iv, E1, 90), settle(T.pe, D, 30)
        t1 = time.time()
        now = count()
        dup = {k: n for k, n in now.items() if n > max(1, base.get(k, 0))}
        v = past_all(t0)
        res(a is not None and b is not None and not v and not dup, f"{what}: back by itself, nothing twice", f"rc {rc}; {t1 - t0:.0f}s; exit {a}, Direct {b}; {span(v)}; twice {dup}; head {head()}; events {evc(t0)}")
        if a is None or b is None:
            sh("sysctl", "-qw", "net.ipv4.ip_forward=1")
            note(f"{what}: ip_forward put back by hand — exit {settle(T.iv, E1, 30)}, Direct {settle(T.pe, D, 30)}")
    sh("ufw", "--force", "disable", check=False)


# ------------------------------------------------------------------------------------------------ доследование: занятый адрес входа, g_dns, ufw
def views(ds, t0):
    return {d.tag: tally(seen.of({d.tag}, t0))[:260] or "nothing" for d in ds}


def thiefx():
    """Чужой контейнер занял адрес входа AmneziaWG в связи и ушёл: что говорит панель, когда и чем вернулось."""
    if not CONT:
        return note("container mode only")
    kind, base = link_()
    if kind == "veth":
        return note("no Docker network")
    kicks()
    img = sh("docker", "inspect", "-f", "{{.Config.Image}}", RT).stdout.strip()
    for what, thief in (("taken out of the link", False), ("its address taken for 35 s", True)):
        t0 = time.time()
        sh("docker", "network", "disconnect", "-f", "awgr-link", IN_AWG)
        if thief:
            r = sh("docker", "run", "-d", "--name", "ya-thief", "--network", "awgr-link", "--ip", str(base + 3), "--entrypoint", "sleep", img, "600", check=False)
            note(f"thief rc {r.returncode} {(r.stderr or '')[-160:]}")
            for _ in range(5):
                time.sleep(7)
                note(f"{what} +{time.time() - t0:.0f}s: head {head()}; {views(T.iv, time.time() - 3)}")
            sh("docker", "rm", "-f", "ya-thief", check=False)
        t1 = time.time()
        got = None
        while time.time() - t1 < 200 and got is None:
            got = settle(T.iv, E1, 15)
            if got is None:
                ips = sh("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", IN_AWG).stdout
                m = {k: v.get("IPAddress") for k, v in json.loads(ips).items()}
                note(f"{what}, free for {time.time() - t1:.0f}s: networks {m}; addresses {inns(IN_AWG, 'sh', '-c', 'ip -o -4 addr | cut -c1-60').stdout.split(chr(10))}; table 7000 {inns(IN_AWG, 'ip', 'route', 'show', 'table', '7000').stdout.strip()}; neigh {inns(IN_AWG, 'ip', 'neigh').stdout.strip()[:200]}; head {head()}; {views(T.iv, time.time() - 3)}")
        res(got is not None, f"{what}: back after the address is free", f"{time.time() - t1:.0f}s; events {evs_of(t0)[:6]}")
        print(sh("sh", "-c", f"docker logs --since {int(time.time() - t0) + 1}s awg-router 2>&1 | grep -v 'GET\\|POST' | tail -25").stdout, flush=True)
        res(not past_all(t0), f"{what}: nothing past", span(past_all(t0)))
        settle(T.iv, E1, 60)
    # DNS стража стёрт: что с именами у клиента
    for c, d in ((IN_AWG, T.iv[0]), (IN_WG, T.iv[1])):
        t0 = time.time()
        inns(c, "nft", "flush", "chain", "ip", "awgr_guard", "g_dns")
        time.sleep(60)
        note(f"g_dns flushed in {c}: a minute later {views([d], time.time() - 5)}; head {head()}; events {evc(t0)}")
        a = settle([d], E1, 5)
        res(a is not None, f"g_dns flushed in {c}: the panel puts it back within a minute", str(a))
        sh("docker", "restart", "-t", "1", c, check=False)
        settle(T.iv, E1, 90)
    kicks(False)


def ufw_step():
    """ufw включают на сервере, где его не было (порты разрешены): с правилами панели на месте; потом — после чужого iptables -F."""
    s_ = api("GET", "server")
    ports = [x for x in (s_.get("port"), (s_.get("wg") or {}).get("port"), (s_.get("socks") or {}).get("port"), env("PANEL_PORT")) if x]
    stand = lambda: [accept(f"dch{d.n}") for d in T.devs.values()] + [accept("dsh"), accept("deh")]  # noqa: E731
    for x in (22, *ports):
        sh("ufw", "allow", str(x), check=False)

    def step(what, *cmds, lim=60):
        t0 = time.time()
        sh("systemctl", "stop", "ya-ufw.timer", check=False)
        sh("systemd-run", "--unit", "ya-ufw", "--on-active=240", "ufw", "--force", "disable", check=False)      # машина GitHub не должна потерять связь
        note(f"{what} …")
        rc = [sh(*c, check=False, timeout=90).returncode for c in cmds]
        stand()
        a, b = settle(T.iv, E1, lim), settle(T.pe, D, 20)
        inp = [x for x in sh("iptables", "-w", "-S", "INPUT", check=False).stdout.splitlines() if "ufw" not in x]
        res(a is not None and b is not None and not past_all(t0), what, f"rc {rc}; exit {a}, Direct {b}; {span(past_all(t0))}; INPUT {inp}; head {head()}; events {evc(t0)}")
        if a is None or b is None:
            note(f"{what}: {views(T.iv + T.pe, time.time() - 5)}")
        return a is not None and b is not None
    return step


def ufwa():
    """ufw включён на работающем сервере, ничего до этого не стирали."""
    if CONT:
        return note("host mode only")
    step = ufw_step()
    step("ufw enabled, nothing flushed before", ["ufw", "--force", "enable"], lim=40)
    step("ufw reload", ["ufw", "reload"], lim=40)
    step("ufw disabled", ["ufw", "disable"], lim=40)


def ufwb():
    """Чужой iptables -F, а ufw включают после."""
    if CONT:
        return note("host mode only")
    step = ufw_step()
    step("iptables -F, no ufw", ["iptables", "-w", "-F"], lim=90)
    if not step("… and ufw enabled a minute later", ["ufw", "--force", "enable"], lim=70):
        t0 = time.time()
        sh("docker", "restart", "awg-router", check=False)
        a, b = settle(T.iv, E1, 60), settle(T.pe, D, 20)
        note(f"the panel restarted: exit {a}, Direct {b}; {time.time() - t0:.0f}s")
    sh("ufw", "--force", "disable", check=False)


# ------------------------------------------------------------------------------------------------ чужое под именами панели; чужие строки PostUp
def pass_lens(n=5):
    a, lens = Api(), []
    for _ in range(n):
        b = a("GET", "state")["engine"]["last_reconcile"]
        t = time.time()
        a("POST", "reapply", {})
        while a("GET", "state")["engine"]["last_reconcile"] == b and time.time() - t < 60:
            time.sleep(0.03)
        lens.append(round(time.time() - t, 2))
        time.sleep(1)
    return lens


def foreignx():
    """Чужая сеть с именем связи, чужая сеть на её подсети, чужой контейнер с именем маршрутизатора, образа маршрутизатора нет, сто чужих контейнеров."""
    if not CONT:
        return note("container mode only")
    kind, base = link_()
    if kind == "veth":
        return note("no Docker network")
    kicks()
    img = sh("docker", "inspect", "-f", "{{.Config.Image}}", RT).stdout.strip()
    ins = (IN_AWG, IN_WG, "awg-router-socks")

    def off():
        sh("docker", "stop", "-t", "15", "awg-router", timeout=60)

    def no_link():
        sh("docker", "rm", "-f", RT, check=False)
        for c in ins:
            sh("docker", "network", "disconnect", "-f", "awgr-link", c, check=False)
        r = sh("docker", "network", "rm", "awgr-link", check=False)
        return r.returncode

    def look(what, undo, good=False):
        """Панель запущена на чужом: что видит человек и клиент; чужое убрали — вернулось ли само."""
        t0 = time.time()
        sh("docker", "start", "awg-router")
        a = settle(T.iv, E1, 45)
        h = head()
        time.sleep(3)
        v = past_all(t0)
        res(not v and (a is not None or not good), f"{what}: nothing past", f"clients at the exit {a}; head {h}; {span(v)}; events {[x[1:] for x in evs_of(t0) if x[2] in ('error', 'warn')][:4]}")
        if undo:
            t1 = time.time()
            undo()
            b, c = settle(T.iv, E1, 90), settle(T.pe, D, 30)
            res(b is not None and c is not None and not past_all(t1), f"{what}: undone — back by itself", f"{b}s, Direct {c}s; {span(past_all(t1))}; head {head()}")
            if b is None or c is None:
                note(f"networks of the inputs {[sh('docker', 'inspect', '-f', '{{json .NetworkSettings.Networks}}', x, check=False).stdout[:300] for x in ins[:2]]}")
                sh("docker", "restart", "-t", "1", *ins, check=False)
                note(f"the inputs restarted by hand: {settle(T.iv, E1, 90)}s")
    off()
    rc = no_link()
    sh("docker", "network", "create", "awgr-link")
    look(f"a foreign network has the link's name (link removed rc {rc})", lambda: sh("docker", "network", "rm", "awgr-link", check=False))
    off()
    no_link()
    sh("docker", "network", "create", "--subnet", f"{base}/28", "ya-same")
    look("a foreign network has the link's subnet", None, good=True)
    note(f"the link now {link_()}")
    sh("docker", "network", "rm", "ya-same", check=False)
    off()
    sh("docker", "rm", "-f", RT)
    sh("docker", "run", "-d", "--name", RT, "--entrypoint", "sleep", img, "3600")
    look("a foreign container has the router's name", lambda: sh("docker", "rm", "-f", RT))
    # образ маршрутизатора пропал (docker image prune -a, уборка), а контейнер удалён
    tag = "awg-router-net:latest"
    iid = sh("docker", "image", "inspect", "-f", "{{.Id}}", tag, check=False).stdout.strip()
    t0 = time.time()
    r = sh("docker", "rmi", "-f", tag, check=False)
    sh("docker", "rm", "-f", RT)
    a = settle(T.iv, E1, 60)
    res(not past_all(t0), "the router and its image tag are gone: nothing past", f"rmi rc {r.returncode}; back {a}; head {head()}; events {[x[1:] for x in evs_of(t0) if x[2] in ('error', 'warn')][:4]}")
    if a is None:
        sh("docker", "tag", iid, tag, check=False)
        res(settle(T.iv, E1, 60) is not None, "the image is back: the router is made again", f"{head()}")
    before = pass_lens()
    sh("sh", "-c", f"for i in $(seq 100); do docker run -d --name ya-n$i --network none --entrypoint sleep {img} 3600 >/dev/null; done", timeout=600)
    time.sleep(5)
    after = pass_lens()
    t0 = time.time()
    sh("docker", "restart", "-t", "1", IN_AWG)
    b = settle(T.iv, E1, 60)
    res(b is not None and max(after) < 5, "a hundred other containers: the pass", f"{before} → {after} s; the AmneziaWG input restarted: back in {b}s; {span(past_all(t0))}")
    sh("sh", "-c", "docker rm -f $(docker ps -aq --filter name=ya-n) >/dev/null", check=False, timeout=600)
    kicks(False)


def hookx():
    """Хост: у владельца свои строки в PostUp — в скобках, с `| logger`, с `&&`, с проверкой; чужой `iptables -F`: вернулись ли, не задвоились ли."""
    if CONT:
        return note("host mode only")
    cf = "/etc/amnezia/amneziawg/awg0.conf"
    s = open(cf).read()
    extra = ["(iptables -A FORWARD -s 10.8.1.0/24 -m comment --comment own1 -j ACCEPT; iptables -A FORWARD -d 10.8.1.0/24 -m comment --comment own2 -j ACCEPT) 2>&1 | logger -t own",
             "iptables -t nat -A POSTROUTING -s 10.8.1.0/24 -m comment --comment own3 -j MASQUERADE && echo ok",
             "iptables -A INPUT -i %i -p icmp -m comment --comment own4 -j ACCEPT || true",
             "iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -m comment --comment own5 -j TCPMSS --clamp-mss-to-pmtu"]
    i = s.index("[Peer]") if "[Peer]" in s else len(s)
    open(cf, "w").write(s[:i].rstrip("\n") + "\n" + "".join(f"PostUp = {x}\n" for x in extra) + "\n" + s[i:])
    sh("systemctl", "restart", "awg-quick@awg0", timeout=60)
    settle(T.iv, E1, 60)
    own = lambda: sorted(re.findall(r"own\d", sh("iptables-save", check=False).stdout))  # noqa: E731
    base = own()
    note(f"own lines after the start {base}")
    for what, cmds in (("iptables -F, -t nat -F and -t mangle -F", [("-F",), ("-t", "nat", "-F"), ("-t", "mangle", "-F")]), ("iptables -t nat -F only", [("-t", "nat", "-F")])):
        t0 = time.time()
        for c in cmds:
            sh("iptables", "-w", *c)
        for d in T.devs.values():
            accept(f"dch{d.n}")
        accept("dsh"), accept("deh")
        time.sleep(75)
        a, b = settle(T.iv, E1, 30), settle(T.pe, D, 30)
        time.sleep(62)
        now = own()
        res(a is not None and b is not None and all(now.count(x) <= 1 for x in now), f"own PostUp lines, {what}: the clients go, nothing twice", f"exit {a}, Direct {b}; own lines {base} → {now}; events {evc(t0)}; {span(past_all(t0))}")
    sh("systemctl", "stop", "awg-quick@awg0", check=False, timeout=60)
    open(cf, "w").write(s)
    sh("systemctl", "start", "awg-quick@awg0", check=False, timeout=60)
    settle(T.iv, E1, 60)



# ------------------------------------------------------------------------------------------------ Ф1.25: IPv6
V6 = "import socket,sys\ns=socket.socket(10,2)\nfor i in range(20): s.sendto(b'v6',('fd66:9::2',9))\nt=socket.socket(10,1); t.settimeout(1)\ntry: t.connect(('fd66:9::2',80)); print('open')\nexcept OSError as e: print(type(e).__name__, e.errno)"


def v6():
    """Сервер раздаёт клиентам IPv6 (сторонний скрипт, рука владельца): с сайта IPv6 не должно быть видно ни пакета — с панелью, без неё, после перезапуска."""
    sh("ip", "addr", "add", "fd66:9::1/64", "dev", "dsh", check=False)
    nx("ds", "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0", check=False)
    nx("ds", "ip", "addr", "add", "fd66:9::2/64", "dev", "eth0", check=False)
    nx("ds", "ip", "-6", "route", "replace", "default", "via", "fd66:9::1", check=False)
    was = sh("sysctl", "-n", "net.ipv6.conf.all.forwarding").stdout.strip()
    sh("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
    for c in ("FORWARD", "DOCKER-USER"):
        sh("ip6tables", "-w", "-I", c, "-j", "ACCEPT", check=False)
    got = []
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
    s.bind(("dsh", 3)), s.settimeout(0.3)      # все протоколы: исходящее видно только так
    on = [True]

    def run():
        while on[0]:
            try:
                p, a = s.recvfrom(2000)
            except OSError:
                continue
            if len(p) >= 40 and p[0] >> 4 == 6 and p[8:10] == b"\xfd\x66" and p[24:28] == b"\xfd\x66\x00\x09" and p[8:12] != b"\xfd\x66\x00\x09":
                got.append((time.time(), socket.inet_ntop(10, p[8:24])))
    threading.Thread(target=run, daemon=True).start()

    def prep(d, c, ifn, k):
        inn = (lambda *a: inns(c, *a)) if CONT else (lambda *a: sh(*a, check=False))
        inn("sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0", f"net.ipv6.conf.{ifn}.disable_ipv6=0", "net.ipv6.conf.all.forwarding=1")
        inn("ip", "addr", "add", f"fd66:{k}::1/64", "dev", ifn)
        tool = f"{W}/awg"
        pk = d.key
        ip4 = re.search(r"Address *= *([\d.]+)", d.conf).group(1)
        r = sh("docker", "exec", c, "sh", "-c", f"(wg set {ifn} peer '{pk}' allowed-ips {ip4}/32,fd66:{k}::2/128 || awg set {ifn} peer '{pk}' allowed-ips {ip4}/32,fd66:{k}::2/128)", check=False) if CONT else \
            sh("sh", "-c", f"awg set {ifn} peer '{pk}' allowed-ips {ip4}/32,fd66:{k}::2/128 || /usr/local/lib/awg-router/bin/wg set {ifn} peer '{pk}' allowed-ips {ip4}/32,fd66:{k}::2/128", check=False)
        nx(d.ns, "sysctl", "-qw", f"net.ipv6.conf.{d.dev}.disable_ipv6=0", check=False)
        nx(d.ns, "ip", "addr", "add", f"fd66:{k}::2/64", "dev", d.dev, check=False)
        nx(d.ns, tool, "set", d.dev, "peer", d.pub, "allowed-ips", "0.0.0.0/0,::/0", check=False)
        nx(d.ns, "ip", "-6", "route", "replace", "fd66:9::/64", "dev", d.dev, check=False)
        sh("ip", "-6", "route", "replace", f"fd66:{k}::/64", "dev", ifn, check=False) if not CONT else None
        return r.returncode
    ph, ro = T.pe[0], T.iv[1]
    ctl = [prep(ph, IN_AWG, "awg0", 1), prep(ro, IN_WG, "awgw0", 2)]

    def shot(what):
        t0 = time.time()
        a = [nx(d.ns, sys.executable, "-I", "-c", V6, check=False).stdout.strip() for d in (ph, ro)]
        time.sleep(1)
        n = [x for x in got if x[0] >= t0]
        return n, a
    n, a = shot("with the panel")
    res(not n, "a client with IPv6 in the tunnel: not a packet of it leaves", f"peers set {ctl}; {len(n)} out; the client hears {a}")
    if not CONT:                        # контроль: без таблицы панели — уходит (на хосте дорога есть)
        sh("nft", "delete", "table", "ip6", "awgr6", check=False)
        n, a = shot("control")
        res(bool(n), "control: without the panel's IPv6 table it does leave (the instrument sees it)", f"{len(n)} {sorted({x[1] for x in n})[:3]}; {a}")
        time.sleep(14)
        n, a = shot("back")
        res(not n, "the table was wiped: the next pass puts it back", f"{len(n)} out; {a}")
    on[0] = False
    sh("sysctl", "-qw", f"net.ipv6.conf.all.forwarding={was}", check=False)
    for c in ("FORWARD", "DOCKER-USER"):
        sh("ip6tables", "-w", "-D", c, "-j", "ACCEPT", check=False)

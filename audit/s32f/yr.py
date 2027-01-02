# ВРЕМЕННЫЕ сценарии исправлений Я, чат 3б: маскировка и порты сервера (исполняется в dv.py; помощники — yb.py, yp.py, yh.py, yn.py)
import base64
NO1500 = """#!/bin/bash
# стенд: AmneziaWG, который не берёт S4 = 1500
if [ "$1" = up ] && grep -q '^S4 = 1500' "${@: -1}" /etc/amnezia/amneziawg/awg0.conf 2>/dev/null; then echo "Unable to modify interface: Invalid argument"; exit 1; fi
exec -a "$0" "$(dirname "$0")/awg-quick.ya" "$@"
"""


def refuse(on=True):
    """Сервер не берёт значение, которое панель считает верным: awg-quick в контейнере или на хосте отказывает S4 = 1500."""
    if HOST:
        path = sh("sh", "-c", "command -v awg-quick").stdout.strip()
        if on:
            os.rename(path, path + ".ya")
            with open(path, "w") as f:
                f.write(NO1500)
            os.chmod(path, 0o755)
        else:
            os.rename(path + ".ya", path)
        return path
    path = sh("docker", "exec", IN_AWG, "sh", "-c", "command -v awg-quick").stdout.strip()
    if on:
        with open(f"{W}/no1500", "w") as f:
            f.write(NO1500)
        os.chmod(f"{W}/no1500", 0o755)
        sh("docker", "exec", IN_AWG, "mv", path, path + ".ya")
        sh("docker", "cp", f"{W}/no1500", f"{IN_AWG}:{path}")
    else:
        sh("docker", "exec", IN_AWG, "mv", path + ".ya", path)
    return path


def fielded(r):
    m = re.search(r'"field": *"([^"]+)"', r[0])
    return m[1] if m else None


def bjmax():
    """Я6а.01, 08: чего AmneziaWG не берёт, не берёт и панель — у поля и без обрыва; сервер, который не запустился со старым файлом, лечится на вкладке."""
    base, pe, path = {k: v for k, v in srv()["params"].items() if v}, T.pe, cfile("awg")
    note(f"masking {sorted(base)}; engine {(state().get('awg_engine') or {}).get('server')}")
    t0 = time.time()
    odd = []
    for p, want_ in (({"Jmax": ""}, "params.Jmax"), ({"Jmin": "60"}, "params.Jmax"), ({"S1": "5"}, "params.S1"), ({"S4": ""}, "params.S4"), ({"H1": "", "H2": "1"}, None),
                     ({"HeaderProtectionKey": base["HeaderProtectionKey"][:42] + "B="}, "params.HeaderProtectionKey"), ({"I1": "<R 10>"}, "params.I1"), ({"Jmax": "1281"}, "params.Jmax")):
        r = put({"params": p})
        if r[0] == "ok" or fielded(r) != want_ or r[1] > 5:
            odd.append((p, r[0][:160], r[1]))
        time.sleep(1)
    now_ = {k: v for k, v in srv()["params"].items() if v}
    res(not odd and now_ == base, "values AmneziaWG does not take are refused at the field", f"{odd}; the same masking {now_ == base}")
    time.sleep(3)
    h = ehole(pe, t0)
    res(max(h.values()) < 4 and not evc(t0).get("ev.server_restarted"), "…and nobody was cut off", f"{h}; {evc(t0)}")
    # файл, оставшийся от прежнего выпуска: Jmax стёрт, а сервер перезапустили
    old = open(path).read()
    kicks(True)
    try:
        wrote("awg", re.sub(r"^Jmax = .*\n", "", old, flags=re.M))
        t0 = time.time()
        bounce("awg")
        time.sleep(25)
        up = iup("awg")
        note(f"the file without Jmax, the server restarted: interface {up}; head {head()}; events {evs_of(t0)[:6]}")
        r = put({"params": {"Jc": "7"}})
        note(f"another value on the tab: {r[0][:160]} in {r[1]}s")
        if not up:
            res(fielded(r) == "params.Jmax", "the server is down: the tab names the field that is wrong", r[0][:200])
        t1 = time.time()
        r = put({"params": {"Jmax": base["Jmax"]}})
        ok = settle(of_p("awg", T.iv), E1, 90)
        res(r[0] == "ok" and iup("awg") and ok is not None, "Jmax is put back on the tab: the server is alive", f"{r[0][:160]} in {r[1]}s, restarted {r[2].get('restarted')}; clients back {round(time.time() - t1, 1)}s after; {span(past_all(t0))}; events {evs_of(t1)[:6]}")
        res(not past_all(t0), "…and nobody past", span(past_all(t0)))
        r = put({"params": {"Jc": base["Jc"]}})
        t2 = time.time()
        time.sleep(5)
        res(r[0] == "ok" and not r[2].get("restarted") and max(ehole(pe, t2 - 2).values()) < 4, "…a client-side value on a running server: no restart", f"{r[0]}, {r[2].get('restarted')}, {ehole(pe, t2 - 2)}")
    finally:
        if {k: v for k, v in srv()["params"].items() if v} != base:
            wrote("awg", old)
            bounce("awg")
        note(f"at the end: {settle(T.iv, E1, 90)}s")
        kicks(False)


def bkeep():
    """Я6а.04: сервер не взял новые настройки — прежние вернулись по-настоящему, прежние конфиги работают, мимо никого."""
    kicks(True)
    old, path = srv()["params"], cfile("awg")
    was = open(path).read()
    refuse()
    try:
        for n in range(2):
            t0 = time.time()
            r = put({"params": {"S4": "1500"}})
            ok = settle(of_p("awg", T.iv), E1, 90)
            took = round(time.time() - t0, 1)
            s4 = re.findall(r"^S4 = \S+", open(path).read(), re.M)
            res("restart_failed" in r[0] and s4 == [f"S4 = {old['S4']}"] and srv()["params"]["S4"] == old["S4"], f"the server does not take S4 = 1500: the previous settings are back, try {n + 1}", f"{r[0][:160]} in {r[1]}s; the file {s4}, the tab {srv()['params']['S4']}")
            res(iup("awg") and ok is not None, "…it works with them, the configs handed out before too", f"{took}s with the refusal; {ways()}; events {evs_of(t0)[:6]}; head {head()}")
            v = past_all(t0)
            res(not v, "…and nobody past", f"{span(v)}; WireGuard's holes {ehole(of_p('wg', T.iv), t0)}")
        res(open(path).read() == was, "…the file is the same, byte for byte", "")
    finally:
        refuse(False)
        if srv()["params"].get("S4") != old["S4"] or not iup("awg"):
            wrote("awg", was)
            bounce("awg")
            note(f"put back by hand: {settle(T.iv, E1, 120)}s")
        kicks(False)


CRASH_START = APP_START.replace("awg-quick up /opt/amnezia/awg/awg0.conf\n", "awg-quick up /opt/amnezia/awg/awg0.conf || exit 1\n")


def bold(start=APP_START):
    """Я6а.10, 04: контейнер с AmneziaWG 1.5 — «Сгенерировать новые»; 1.5 не взял значение — прежние обратно; CRASH_START — падает весь контейнер."""
    if HOST:
        return note("container mode only")
    i = json.loads(sh("docker", "inspect", IN_AWG).stdout)[0]
    tag = os.environ.get("OLD_IMG", "ya-old-awg")
    port = next(iter(i["HostConfig"]["PortBindings"])).split("/")[0]
    src = next(m["Source"] for m in i["Mounts"] if m["Destination"] == "/opt/amnezia/awg")
    mine = f"{W}/appold"
    shutil.rmtree(mine, ignore_errors=True)
    shutil.copytree(src, mine)
    for f in os.listdir(mine):
        if f.startswith("awgr-"):
            os.unlink(f"{mine}/{f}")
    keep = re.compile(r"^(HeaderProtectionKey|ContentPaddingAddition|Rekey\w+|RejectAfterTime|KeepaliveTimeout|MaxHandshakeAttempts|RandomTrailers|DisableCookies|S3|S4|H\d|S\d|J\w+|# I\d) *=.*\n", re.M)
    t = open(f"{mine}/awg0.conf").read()
    t = keep.sub("", t).replace("[Interface]\n", "[Interface]\nJc = 5\nJmin = 10\nJmax = 50\nS1 = 40\nS2 = 80\nH1 = 1111\nH2 = 2222\nH3 = 3333\nH4 = 4444\n", 1)
    with open(f"{mine}/awg0.conf", "w") as f:
        f.write(t)
    with open(f"{W}/app-start.sh", "w") as f:
        f.write(start)
    os.chmod(f"{W}/app-start.sh", 0o755)
    sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
    sh("docker", "stop", "-t", "2", IN_AWG)
    sh("docker", "rename", IN_AWG, "ya-own-aside")
    sh("docker", "network", "disconnect", "-f", "awgr-link", "ya-own-aside", check=False)
    sh("docker", "update", "--restart", "no", "ya-own-aside")
    # ключи — внутри контейнера, а не на диске хоста: так у приложения
    sh("docker", "create", "--name", IN_AWG, "--restart", "always", "--privileged", "--sysctl", "net.ipv4.conf.all.rp_filter=2", "-p", f"{port}:{port}/udp",
       "--entrypoint", "dumb-init", "--no-healthcheck", tag, "/opt/amnezia/start.sh")
    sh("docker", "cp", f"{mine}/.", f"{IN_AWG}:/opt/amnezia/awg")
    sh("docker", "cp", f"{W}/app-start.sh", f"{IN_AWG}:/opt/amnezia/start.sh")
    sh("docker", "start", IN_AWG)
    sh("docker", "start", "awg-router")
    api.op = None
    time.sleep(15)
    phones = of_p("awg", T.iv)
    renew(of_p("awg"))
    kicks(True)
    ok = settle(phones, E1, 90)
    s = srv()
    res(ok is not None, "a container with the previous AmneziaWG (1.5) is taken, its clients go by the rules", f"{ok}s; version on the tab {s.get('version')}; awg {sh('docker', 'exec', IN_AWG, 'awg', '--version', check=False).stdout.strip()[:60]}; head {head()}")
    was = {k: v for k, v in s["params"].items() if v}
    conf = lambda: sh("docker", "exec", IN_AWG, "cat", "/opt/amnezia/awg/awg0.conf", check=False).stdout  # noqa: E731
    text0 = conf()
    # значение, которого 1.5 не знает
    t0 = time.time()
    r = put({"params": {"HeaderProtectionKey": base64.b64encode(os.urandom(32)).decode(), "S3": "12", "S4": "12"}})
    ok = settle(phones, E1, 120)
    now_ = {k: v for k, v in srv()["params"].items() if v}
    res("restart_failed" in r[0] and now_ == was and ok is not None, "1.5 doesn't take the header key: the previous settings are back, the configs work", f"{r[0][:160]} in {r[1]}s; back in {round(time.time() - t0, 1)}s; the tab is as it was {now_ == was}; restarts {sh('docker', 'inspect', '-f', '{{.RestartCount}}', IN_AWG).stdout.strip()}; events {evs_of(t0)[:6]}")
    v = bad(phones, E1, t0) + bad(of_p("awg", T.bo), NONE, t0)
    res(not v and conf() == text0, "…nobody past, the file is the same", f"{span(v)}; same {conf() == text0}")
    # «Сгенерировать новые»
    new = api("POST", "server/generate", {})["params"]
    t0 = time.time()
    r = put({"params": new})
    res(r[0] == "ok" and iup("awg"), "«Generate new» on a server with AmneziaWG 1.5: it runs with them", f"{sorted(new)}; {r[0][:200]} in {r[1]}s; interface {iup('awg')}; events {evs_of(t0)[:5]}")
    renew(of_p("awg"))
    ok = settle(phones, E1, 90)
    v = bad(phones, E1, t0) + bad(of_p("awg", T.bo), NONE, t0)
    res(ok is not None and not v, "…and the new configs connect, nobody past", f"{ok}s; {span(v)}")
    kicks(False)
    sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
    sh("docker", "rm", "-f", IN_AWG)
    sh("docker", "rename", "ya-own-aside", IN_AWG)
    sh("docker", "update", "--restart", "always", IN_AWG)
    sh("docker", "start", IN_AWG)
    sh("docker", "start", "awg-router")
    api.op = None
    time.sleep(10)
    renew(of_p("awg"))
    note(f"the panel's own container is back: {settle(T.iv, E1, 120)}s")


def bcrash():
    bold(CRASH_START)


def bbusy():
    """Я6а.18: порт сервера занят другой программой — в событиях и шапке словами, а не строкой Docker; порт свободен — сам."""
    for p in ("wg", "awg"):
        on, port = "awg_on" if p == "awg" else "on", sview(p)["port"]
        put(pbody(p, {on: False}))
        time.sleep(12)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _ in range(100):
            try:
                s.bind(("0.0.0.0", port))
                break
            except OSError:
                time.sleep(0.2)
        t0 = time.time()
        r = put(pbody(p, {on: True}))
        time.sleep(45)
        e = [x for x in evs_of(t0) if x[2] == "error"]
        res(e and all("srv.port_busy" in x[3] and str(port) in x[3] for x in e) or "port_busy" in r[0], f"{p}: switched on while its port is taken: the reason in words", f"{r[0][:120]}; {e[:5]}; head {head()}")
        res(len(e) <= 1, "…once", f"{len(e)}")
        t1 = time.time()
        s.close()
        ok = settle(of_p(p, T.iv), E1, 200)
        res(ok is not None, f"{p}: the port is free: back by itself", f"{ok}s; {span(past_all(t0))}; {evc(t1)}")


def bqd():
    """Я6б.15: устройство очереди убрали или выгрузили модуль ifb, пока предел стоит; потом — и модуля нет."""
    hsink()

    def tc(*a, check=False):
        return sh(*a, check=check) if HOST else sh("nsenter", "-t", pid_of(RT), "-n", *a, check=check)
    lim, p = 20, "awg"
    d, call, other = hnew("qd", p), hnew("qc", p), hnew("qw", "wg")
    settle([d, call, other], D, 40)
    d.halt()
    put(pbody(p, {"shaping": {"down": lim, "up": lim}}))
    time.sleep(12)
    speed_now = lambda sec="2": [nt(d.ns, w, SITE, "4", sec, "0").get("mbps") for w in ("down", "up")]  # noqa: E731
    note(f"the limit stands: {speed_now('4')}")

    def back(what, harm):
        t0 = time.time()
        harm()
        ok = None
        while time.time() < t0 + 60:
            r = speed_now()
            if time.time() > t0 + 3 and all(x is not None and 0.6 * lim <= x <= 1.8 * lim for x in r):
                ok = round(time.time() - t0)
                break
        h = ehole([call, other], t0)
        res(ok is not None and max(h.values()) < 15, f"{what}: the internet and the limit are back by themselves", f"in {ok}s, last {r}; the neighbours' holes {h}; {(state().get('shaping') or {}).get('state')}; events {evc(t0)}")
    back("the ifb device is removed", lambda: tc("ip", "link", "del", "awgq0"))
    back("the ifb module is unloaded", lambda: note(f"rmmod ifb: rc {sh('rmmod', 'ifb', check=False).returncode}, left {tc('ip', 'link', 'show', 'awgq0').returncode == 0}"))
    if tc("ip", "link", "show", "awgq0").returncode == 0:
        # модуль выгрузить нельзя, пока устройство есть; `rmmod ifb` его и убирает
        note("ifb: the module is loaded again by the panel")
    # модуля больше нет
    open("/etc/modprobe.d/no-ifb.conf", "w").write("install ifb /bin/false\n")
    t0 = time.time()
    rc = sh("rmmod", "ifb", check=False).returncode
    try:
        time.sleep(25)
        got = speed_now("4")
        h = ehole([call, other], t0)
        res(got[0] is not None and got[1] is not None and got[1] > 1 and max(h.values()) < 15, "the ifb module is gone for good: no upload limit, but the internet works, and the panel says so", f"rmmod {rc}; {got}; holes {h}; {json.dumps(state().get('shaping'))[:200]}; events {evs_of(t0)[:4]}")
    finally:
        os.unlink("/etc/modprobe.d/no-ifb.conf")
    time.sleep(75)
    got = speed_now("4")
    res(all(x is not None and 0.6 * lim <= x <= 1.8 * lim for x in got), "…the module is back: the limit too", f"{got}; {(state().get('shaping') or {}).get('state')}; events {evc(t0)}")
    put(pbody(p, {"shaping": {"down": None, "up": None}}))
    time.sleep(12)
    note(f"without the limit: {speed_now('4')}")
    hdrop(d, call, other)


def bnow():
    """Я0.02: AmneziaWG выключили посреди загрузки — скорости у его клиента больше нет."""
    hsink()
    d = of_p("awg", T.iv)[0]
    d.halt()

    def ask():
        state()
        base = f"http://127.0.0.1:{env('PANEL_PORT')}{env('PANEL_BASE_PATH')}/api/state"
        with api.op.open(urllib.request.Request(base, headers={"X-Speeds": "1"}), timeout=30) as f:
            return (json.loads(f.read()).get("speeds") or {}).get(d.key)

    def view():
        ask()
        time.sleep(4)
        return ask()
    p = subprocess.Popen(["ip", "netns", "exec", d.ns, f"{W}/nt", "down", SITE, "2", "60", "0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(8)
    was = view()
    put(pbody("awg", {"awg_on": False}))
    time.sleep(8)
    now_ = view()
    res(bool(was) and now_ is None, "AmneziaWG is switched off during a download: no speed at its client", f"{was} → {now_}; 12 s later {time.sleep(12) or view()}")
    p.kill()
    put(pbody("awg", {"awg_on": True}))
    wup("awg")
    d.start()
    note(f"on again: {settle(T.iv, E1, 90)}s")


def bform():
    """Я6а.15: «Создать сервер» с пустым портом — свободный из 1000–9999, клиент работает."""
    if not HOST:
        return note("host mode only")
    old = open(cfile("awg")).read()
    sh("systemctl", "disable", "--now", UNIT["awg"], check=False)
    os.rename("/etc/amnezia/amneziawg/awg0.conf", f"{W}/awg0.conf.aside")
    time.sleep(15)
    s = srv()
    note(f"no server: exists {s.get('exists')}, can_init {s.get('can_init')}; head {head()}")
    r = api("POST", "server/init", {"port": 0, "subnet": "10.8.7.0/24"})
    ok = wup("awg", secs=40)
    port = srv()["port"]
    res(ok is not None and 1000 <= port <= 9999, "the port left empty: a free one of 1000-9999", f"{r}; {port}, up in {ok}s")
    u = api("POST", "users", {"name": "First"})
    d = Dev("first", "awg").start(u["public_key"])
    res(settle([d], D, 60) is not None, "…a client of the new server has the internet", "")
    d.down()
    api("DELETE", f"users/{q(u['public_key'])}", quiet=True)
    wrote("awg", old)
    bounce("awg")
    note(f"the previous server is back: {settle(T.iv, E1, 120)}s")

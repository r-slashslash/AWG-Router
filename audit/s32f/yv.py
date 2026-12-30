# ВРЕМЕННЫЙ стенд исправлений Я, чат 1в: перезагрузка и чужие скрипты. Подключается в конце dv.py (exec) и видит всё его и yb.py. Удалить с веткой
# audit-tmp-yafix-1c-st.
AWG_ = lambda ds: [d for d in ds if d.proto == "awg"]  # noqa: E731


def nonft():
    """Хост, nft пропал из системы: серверы поднимаются без панели; потом приходит панель, а nft всё ещё нет."""
    if CONT:
        return note("host mode only")
    kicks()
    nft = sh("sh", "-c", "command -v nft").stdout.strip()
    settle(T.iv, E1, 90)
    sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
    sh("systemctl", "stop", "awg-quick@awg0", "awg-router-wg", timeout=120)
    for x in ("ip awgr", "ip6 awgr6", "inet awgr_out"):
        sh("nft", "delete", "table", *x.split(), check=False)
    mark = "/run/awgr-rules"
    note(f"the mark after the panel's own work: {os.path.exists(mark)}")
    if os.path.exists(mark):
        os.unlink(mark)                     # перезагрузка: /run пуст
    os.rename(nft, nft + ".ya")
    try:
        t0 = time.time()
        r = sh("systemctl", "start", "awg-quick@awg0", timeout=120, check=False)
        time.sleep(12)
        v = bad(AWG_(T.iv), E1, t0) + bad(AWG_(T.bo), NONE, t0)
        why = sh("journalctl", "-u", "awg-quick@awg0", "-n", "30", "--no-pager", check=False).stdout
        res(not v, "no nft in the system, AmneziaWG starts without the panel: nothing past", f"{span(v)}; systemctl {r.returncode}; said in the journal {'waits for the panel' in why}")
        t1 = time.time()
        sh("docker", "start", "awg-router")
        ok = settle(AWG_(T.iv), E1, 120)
        v = bad(AWG_(T.iv), E1, t1) + bad(AWG_(T.bo), NONE, t1)
        res(ok is not None and not v, "no nft in the system, the panel comes: AmneziaWG works", f"{ok}s after the panel's start; {span(v)}; mark {os.path.exists(mark)}; events {evc(t1)}; head {head()}")
        t2 = time.time()
        sh("systemctl", "restart", "awg-quick@awg0", timeout=60, check=False)
        ok = settle(AWG_(T.iv), E1, 60)
        res(ok is not None, "no nft in the system, the service restarted by hand while the panel works", f"{ok}s; events {evc(t2)}")
    finally:
        os.rename(nft + ".ya", nft)
    ok = settle(T.iv, E1, 120)
    note(f"nft is back: everybody in {ok}s")
    kicks(False)


OWNX = ["(iptables -A FORWARD -s 10.8.1.0/24 -m comment --comment own1 -j ACCEPT; iptables -A FORWARD -d 10.8.1.0/24 -m comment --comment own2 -j ACCEPT) 2>&1 | logger -t own",
        "iptables -t nat -A POSTROUTING -s 10.8.1.0/24 -m comment --comment own3 -j MASQUERADE && echo ok",
        "iptables -A FORWARD -i %i -m comment --comment own4 -j ACCEPT 2>&1 | logger -t own"]


def ownx():
    """Хост: свои строки PostUp — в скобках и с `| logger`: чужой сброс, сервер погиб, выключили и включили, ещё раз."""
    if CONT:
        return note("host mode only")
    cf = "/etc/amnezia/amneziawg/awg0.conf"
    s = open(cf).read()
    i = s.index("[Peer]") if "[Peer]" in s else len(s)
    open(cf, "w").write(s[:i].rstrip("\n") + "\n" + "".join(f"PostUp = {x}\n" for x in OWNX) + "\n" + s[i:])
    sh("systemctl", "restart", "awg-quick@awg0", timeout=60)
    settle(T.iv, E1, 60)
    own = lambda: sorted(re.findall(r"own\d", sh("iptables-save", check=False).stdout))  # noqa: E731
    base = own()
    stand = lambda: [accept(f"dch{d.n}") for d in T.devs.values()] + [accept("dsh"), accept("deh")]  # noqa: E731
    nat = lambda: len([x for x in sh("iptables-save", check=False).stdout.splitlines() if "MASQUERADE" in x and "10.8.1.0/24" in x and "own" not in x])  # noqa: E731
    note(f"own lines after the start {base}")
    t0 = time.time()
    for c in (("-F",), ("-t", "nat", "-F")):
        sh("iptables", "-w", *c)
    stand()
    time.sleep(80)
    a = settle(T.iv, E1, 30)
    res(a is not None and own() == base and nat() == 1, "own PostUp lines, iptables -F: all of them are back, once", f"exit {a}; own {base} → {own()}; NAT of the panel ×{nat()}; events {evc(t0)}")
    pids = sh("pgrep", "-f", "amneziawg-go awg0", check=False).stdout.split()
    if pids:
        t0 = time.time()
        for p in pids:
            os.kill(int(p), signal.SIGKILL)
        a = settle(AWG_(T.iv), E1, 90)
        res(a is not None and own() == base and nat() == 1, "own PostUp lines, the server's program killed: the panel starts it again", f"{a}s; own {own()}; NAT ×{nat()}; events {evc(t0)}; head {head()}")
    else:
        note("the server is on the kernel module: nothing to kill")
    for k in (1, 2):
        t0 = time.time()
        r1 = api("PUT", "server", {"awg_on": False}, quiet=True)
        time.sleep(14)
        off = (own(), nat())
        up0 = os.path.exists("/sys/class/net/awg0")
        t1 = time.time()
        r2 = api("PUT", "server", {"awg_on": True}, quiet=True)
        a = settle(AWG_(T.iv), E1, 90)
        res(a is not None and not up0 and off[0] == [] and own() == base and nat() == 1, f"own PostUp lines, AmneziaWG off and on again ({k})",
            f"on in {a}s; while off: own {off[0]}, NAT ×{off[1]}, awg0 {up0}; now own {own()}, NAT ×{nat()}; answers {r1 is not None} {r2 is not None}; events {evc(t0)}; {time.time() - t1:.0f}s")
    sh("systemctl", "stop", "awg-quick@awg0", check=False, timeout=60)
    open(cf, "w").write(s)
    sh("iptables", "-w", "-t", "nat", "-S", check=False)
    for ln in sh("iptables-save", check=False).stdout.splitlines():
        if re.search(r"own\d", ln):
            sh("iptables", "-w", *(["-t", "nat"] if "POSTROUTING" in ln else []), *ln.replace("-A ", "-D ", 1).replace('"', "").split(), check=False)
    sh("systemctl", "start", "awg-quick@awg0", check=False, timeout=60)
    settle(T.iv, E1, 60)


NFTW = r"""#!/bin/sh
# ворота порта не отвечают, пока лежит /tmp/ya-dead; остальное — как есть
if [ -e /tmp/ya-dead ]; then
  for a in "$@"; do last=$a; done
  if [ "$last" = - ]; then
    t=$(cat)
    case "$t" in *"table inet awgr_gate"*) sleep 40; exit 1 ;; esac
    printf '%s\n' "$t" | exec "$0.real" "$@"; exit
  fi
fi
exec "$0.real" "$@"
"""


def _gate_steps(ivp, W1, kill_in):
    n = sh("docker", "exec", "awg-router", "sh", "-c", "command -v nft").stdout.strip()
    sh("docker", "exec", "awg-router", "mv", n, n + ".real")
    sh("docker", "exec", "-i", "awg-router", "sh", "-c", f"cat >{n}; chmod 755 {n}", input=NFTW)
    dead = lambda on: sh("docker", "exec", "awg-router", *(["touch"] if on else ["rm", "-f"]), "/tmp/ya-dead")  # noqa: E731
    settle(ivp, E1, 90)
    pid0 = pid_of(IN_AWG)
    dead(True)
    t0 = time.time()
    r = api("POST", "server/restart", {}, quiet=True, tries=1)
    time.sleep(2)
    v = W1(t0)
    note(f"the button while the port can't be closed: answer {json.dumps(r, ensure_ascii=False)[:200]}; the same container process {pid_of(IN_AWG) == pid0}; past {span(v)}")
    res(not v, "the port can't be closed: the restart button lets nobody past", span(v))
    dead(False)
    settle(ivp, E1, 90)
    dead(True)
    t0 = time.time()
    kill_in()
    ran = 0
    time.sleep(1)                               # сразу после kill Docker ещё показывает прежнюю программу
    while time.time() - t0 < 75:
        ran += bool(pid_of(IN_AWG))
        time.sleep(0.25)
    v = W1(t0)
    res(not v and not ran, "the port can't be closed: the killed container isn't started, nothing past", f"seen running {ran}×; {span(v)}; head {head()}; events {evc(t0)}")
    t1 = time.time()
    dead(False)
    ok = settle(ivp, E1, 120)
    v = W1(t1)
    res(ok is not None and not v, "the port can be closed again: the panel starts the container by itself", f"{ok}s; {span(v)}; events {evc(t1)}")
    sh("docker", "exec", "awg-router", "mv", n + ".real", n)


def gatex():
    """Контейнер «не панели» (как в applike), а nft хоста не отвечает на ворота порта."""
    if not CONT:
        return note("container mode only")
    src = open(f"{HERE}/yb.py", encoding="utf-8").read()
    a = src.index("def applike():")
    body = src[a:src.index("\ndef ", src.index("# назад — свой контейнер"))]
    i, j = body.index('    acts = [("docker restart — past the panel"'), body.index("    # назад — свой контейнер")
    code = body[:i].replace("def applike():", "def _gatex():") + "    _gate_steps(ivp, W1, kill_in)\n" + body[j:]
    ns = globals()
    exec(compile(code, "gatex", "exec"), ns)
    ns["_gatex"]()


def liex():
    """Выбрали выход, который лежит (резерв «Напрямую»), и сервер «перезагрузился» до панели: клиент закрыт, а не идёт напрямую (Я1б.01)."""
    d = T.pe[0]                                 # «Напрямую»
    pk = d.key
    d.fast = False
    d.kick(True)                                # стучится раз в секунды: не ждать срока сеанса
    uid = many_exits(1)[0]
    api("PUT", f"upstreams/{uid}", {"fallback": "direct"})
    try:
        time.sleep(50)                          # дальше выход «лежит», и клиенты идут по резерву
        api("PUT", f"clients/{q(pk)}", {"outbound": f"up:{uid}"})
        time.sleep(3)
        a = settle([d], D, 40)
        note(f"a dead exit is chosen: by its fallback the client goes Direct in {a}s; {[ (u['name'], (u.get('health') or {}).get('state')) for u in state()['upstreams']]}")
        time.sleep(12)                          # проход прошёл — файл записан
        sh("docker", "stop", "-t", "15", "awg-router", timeout=60)
        restart_servers()
        t1 = time.time()
        time.sleep(15)
        v = seen.of({d.tag}, t1)
        res(not v, "a dead exit was chosen, the servers start before the panel: the client waits for it, not Direct", f"{len(v)} answers {tally(v)[:200]}")
        sh("docker", "start", "awg-router")
        ok = settle([d], D, 120)
        res(ok is not None, "the panel is back: by the fallback again", f"{ok}s")
    finally:
        api("PUT", f"clients/{q(pk)}", {"outbound": "inherit"}, quiet=True)
        time.sleep(3)
        api("DELETE", f"upstreams/{uid}", quiet=True)
        d.kick(False)
        settle([d], D, 60)

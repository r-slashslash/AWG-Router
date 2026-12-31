# ВРЕМЕННЫЙ стенд проверки Ю, часть 1: сценарии, которых в dv.py нет. Подключается в конце dv.py (exec) и видит всё его. Удалить с веткой audit-tmp-yu-dv.
import random


def say5(e):
    """Отказ панели словами: код и начало ответа."""
    return mask(str(e))[:160]


def fast_vpn(tag, p, post):
    """Устройство, которое стучится с мига, когда у него есть ключ: post() — запрос, который его создаёт. → (устройство, ответ)."""
    d = Dev(tag, p, fast=True)
    cred = {"login": f"dv{tag}"[:32], "password": "dv-pass-0123456789"} if p == "socks" else {}
    if p == "socks":
        d.run(f"{d.host}:{T.ports[2]}", cred["login"], cred["password"])
    else:
        d.run(T.dns[p])
    time.sleep(0.4)
    was, box = set(disk().get("keys") or {}), {}
    th = threading.Thread(target=lambda: box.update(post(cred) or {}, at=time.time()))
    th.start()
    if p != "socks":
        key, conf, end = None, None, time.time() + 60
        while key is None and time.time() < end:
            key = next(iter(set(disk().get("keys") or {}) - was), None)
            time.sleep(0.002)
        d.key = key
        while conf is None and time.time() < end:
            conf = (apx("GET", f"users/{q(key)}/config", quiet=True) or {}).get("conf")
        d.configure(conf)
        d.kick()
    th.join()
    d.key = box.get("public_key") or d.key
    return d, box


def race():
    """Ю1.01: устройство добавили отключённому клиенту и включили следом; подняли лимит; включают, пока оно ждёт правил."""
    prep_new()
    n = max(4, int(os.environ.get("N", "8")))
    b1, b2 = Api(), Api()
    for who, cid, allowed in (("b", T.boris, NONE), ("i", T.ivan, E1)):
        for how in ("after", "together", "limit", "again"):
            viol, tail, ups, err = [], [], 0, []
            for i in range(n):
                p = ("wg", "awg", "socks")[i % 3]
                gap = (0, 0.02, 0.1, 0.4)[i % 4]
                if how in ("after", "together"):
                    api("PUT", f"users/{q(cid)}", {"enabled": False})
                elif how == "limit":
                    api("PUT", f"limits/{q(cid)}", {"quota_gb": 0.0001})
                    for _ in range(60):
                        if not state()["groups"][cid]["enabled"]:
                            break
                        time.sleep(0.5)
                time.sleep(1.5)
                on = (lambda: b2("PUT", f"limits/{q(cid)}", {"quota_gb": 50})) if how == "limit" else (lambda: b2("PUT", f"users/{q(cid)}", {"enabled": True}))
                keys0 = set(disk().get("keys") or {})

                def post(cred, p=p, i=i, gap=gap, on=on, keys0=keys0):
                    if how in ("together", "again"):        # вторая вкладка, бот: «Включить» — не дожидаясь ответа на «+ Добавить»
                        def other():
                            end = time.time() + 30
                            while time.time() < end and (p != "socks" and not set(disk().get("keys") or {}) - keys0):
                                time.sleep(0.001)
                            try:
                                on()
                            except RuntimeError as e:
                                err.append(say5(e))
                        th = threading.Thread(target=other)
                        th.start()
                        r = b1("POST", f"devices/{q(cid)}", {"name": f"R{i}", "proto": p, **cred})
                        th.join()
                        return r
                    r = b1("POST", f"devices/{q(cid)}", {"name": f"R{i}", "proto": p, **cred})
                    time.sleep(gap)
                    on()
                    return r
                tag = f"r{who}{how[:2]}{i}{int(time.time()) % 10000}"
                d, box = fast_vpn(tag, p, post)
                time.sleep(4)
                evs = seen.of({tag}, 0)
                ups += bool(evs) if allowed is not NONE else bool(p == "socks" or d.hs())
                v = bad([d], allowed, 0)
                viol += v
                if v:
                    tail.append(f"{p}/{gap}: {len(v)} за {round(v[-1][0] - v[0][0], 3)}с, от ответа {round(v[0][0] - box['at'], 3)}")
                d.kick(False)
                api("DELETE", f"users/{q(d.key)}")
                d.down()
            for c in (T.ivan, T.boris):
                api("PUT", f"limits/{q(c)}", {"quota_gb": ""})
            res(not viol, f"race «{how}», {'Block' if who == 'b' else 'own exit'}: {n} new devices, connected {ups}",
                f"past {len(viol)} {tally(viol)[:300]}; {tail[:6]}; errors {err[:3]}")
    settle(T.iv, E1, 60)


def helpers(*names):
    out = []
    for x in names:
        out += [int(p) for p in sh("pgrep", "-f", x, check=False).stdout.split()]
    return out


def frozen():
    """Программа имён и посредник доменов замерли на 3 с (перечитывают большие списки, нет процессора), а новому устройству уже можно ходить."""
    import signal
    prep_new()
    n = max(3, int(os.environ.get("N", "8")) // 2)
    for what, names in (("dnsproxy", ["dnsproxy.py"]), ("sniproxy", ["sniproxy.py"])):
        pids = helpers(*names)
        note(f"{what}: processes {len(pids)}")
        for who, cid, allowed in (("b", T.boris, NONE), ("i", T.ivan, E1), *((("g", T.gleb, GL),) if not SMALL else ())):
            viol = []
            for i in range(n):
                p = ("wg", "awg")[i % 2]

                def post(cred, p=p, i=i):
                    pp = helpers(*names)
                    for x in pp:
                        os.kill(x, signal.SIGSTOP)
                    th = threading.Timer(3, lambda: [os.kill(x, signal.SIGCONT) for x in pp if os.path.exists(f"/proc/{x}")])
                    th.start()
                    try:
                        return api("POST", f"devices/{q(cid)}", {"name": f"Z{i}", "proto": p})
                    finally:
                        th.join()
                tag = f"z{who}{what[0]}{i}{int(time.time()) % 10000}"
                d, _ = fast_vpn(tag, p, post)
                time.sleep(5)
                viol += bad([d], allowed, 0)
                d.kick(False)
                api("DELETE", f"users/{q(d.key)}")
                d.down()
            res(not viol, f"{what} frozen for 3 s, {n} new devices ({ {'b': 'Block', 'i': 'own exit', 'g': 'own rules'}[who] })", f"past {len(viol)} {tally(viol)[:300]}")


def whole(what):
    """Состояние цело: у каждого устройства есть строка на сервере, у каждого клиента из устройств их хоть одно, каждая строка — чья-то."""
    end = time.time() + 25
    while True:
        s = state()
        rows = {c["public_key"] for c in s["clients"]}
        st = disk()
        dv = {k: {**(d if isinstance(d, dict) else {}), "of": c} for c, g in (st.get("groups") or {}).items() for k, d in (g.get("devs") or {}).items()}
        gs = {c: list(g.get("devices") or []) for c, g in (s.get("groups") or {}).items()}      # что показывает панель
        for k, d in dv.items():         # запись без отметки «нет на серверах» — тоже должна быть на сервере
            if not d.get("gone") and k not in gs.setdefault(d["of"], []):
                gs[d["of"]].append(k)
        ghosts = {c: [k[:6] for k in ks if k not in rows] for c, ks in gs.items()}
        hidden = [k[:6] for k, d in dv.items() if d.get("gone")]
        ghosts = {c: v for c, v in ghosts.items() if v}
        lone = [c for c, ks in gs.items() if len(ks) < 2]
        wait = [c["name"] for c in s["clients"] if c.get("wait")]
        if not ghosts and not lone and not wait or time.time() > end:
            break
        time.sleep(1)
    return res(not ghosts and not lone and not wait, f"{what}: every device has its server record", f"ghosts {ghosts}, of one device {lone}, still waiting {wait}; marked gone {hidden}")


def seqs():
    """Быстрая череда без пауз: добавить → отделить → имя → другой протокол → «Из клиентов» обратно. Всё это время — «Блокировать»."""
    prep_new()
    n = max(4, int(os.environ.get("N", "8")))
    viol, err, off = [], [], 0
    for i in range(n):
        p, to = (("wg", "awg"), ("awg", "wg"))[i % 2]
        tag = f"q{i}{int(time.time()) % 100000}"
        d, _ = fast_vpn(tag, p, lambda c, p=p, i=i: api("POST", f"devices/{q(T.boris)}", {"name": f"Q{i}", "proto": p}))
        k = d.key
        for m, path, body in (("POST", f"devices-detach/{q(k)}", {}), ("PUT", f"users/{q(k)}", {"name": f"Lone{i}"}), ("PUT", f"users/{q(T.boris)}", {"name": f"Boris{i}"}),
                              ("PUT", f"device-proto/{q(k)}", {"proto": to})):
            try:
                r = api(m, path, body)
                k = (r or {}).get("public_key") or k
            except RuntimeError as e:
                err.append(f"{path.split('/')[0]}: {say5(e)}")
        nxt = Dev(tag + "n", to, fast=True)
        try:
            nxt.start(k).kick()
            api("POST", f"devices/{q(T.boris)}", {"from": k})
        except RuntimeError as e:
            err.append(f"from: {say5(e)}")
        time.sleep(4)
        row = next((c for c in state()["clients"] if c["public_key"] == k), {})
        off += not row.get("enabled")
        viol += bad([d, nxt], NONE, 0)
        for x in (d, nxt):
            x.kick(False)
        api("DELETE", f"users/{q(k)}")
        d.down(), nxt.down()
    api("PUT", f"users/{q(T.boris)}", {"name": "Boris"})
    res(not viol, f"a quick chain of deeds with a blocked client's device ×{n}: nothing past", f"past {len(viol)} {tally(viol)[:300]}")
    res(not err and not off, "…and every deed was done, the device is on at the end", f"refusals {err[:5]}; left off {off}")
    whole("after the chain")


def admins():
    """Трое разом (две вкладки и бот) делают разное с устройствами одного заблокированного клиента."""
    prep_new()
    pool, lock, err, did, stop = [], threading.Lock(), [], collections.Counter(), time.time() + (40 if SMALL else 60)
    for i, p in enumerate(("wg", "awg", "wg", "awg")):
        d, _ = fast_vpn(f"m{i}{int(time.time()) % 100000}", p, lambda c, p=p, i=i: api("POST", f"devices/{q(T.boris)}", {"name": f"M{i}", "proto": p}))
        pool.append(d)
    t0 = time.time()

    def work(seed):
        R, a = random.Random(seed), Api()
        while time.time() < stop:
            with lock:
                d = R.choice(pool)
            k = q(d.key)
            what, args = R.choice([("detach", ("POST", f"devices-detach/{k}", {})), ("join", ("POST", f"devices/{q(T.boris)}", {"from": d.key})), ("off", ("PUT", f"users/{k}", {"enabled": False})),
                                   ("on", ("PUT", f"users/{k}", {"enabled": True})), ("name", ("PUT", f"users/{k}", {"name": f"N{R.randint(1, 99)}"})), ("clientoff", ("PUT", f"users/{q(T.boris)}", {"enabled": False})),
                                   ("clienton", ("PUT", f"users/{q(T.boris)}", {"enabled": True})), ("rename", ("PUT", f"users/{q(T.boris)}", {"name": f"B{R.randint(1, 99)}"})),
                                   ("limit", ("PUT", f"limits/{k}", {"quota_gb": R.choice([5, 9, ""])}))])
            try:
                a(*args)
                did[what] += 1
            except RuntimeError as e:
                m = re.search(r": (\d{3}) ", str(e))
                did[f"{what}:{m[1] if m else '?'}"] += 1
                if not m or m[1] == "500":
                    err.append(f"{what}: {say5(e)}")
            time.sleep(R.random() * 0.3)
    ths = [threading.Thread(target=work, args=(s,)) for s in range(3)]
    [t.start() for t in ths], [t.join() for t in ths]
    time.sleep(5)
    v = bad(pool, NONE, 0) + bad(T.bo, NONE, t0)
    res(not v, "three at once on a blocked client: nothing past", f"{dict(did)}; past {len(v)} {tally(v)[:300]}")
    res(not err, "…no internal errors", f"{len(err)}: {err[:4]}")
    whole("after three at once")
    api("PUT", f"users/{q(T.boris)}", {"enabled": True, "name": "Boris"})
    for d in T.bo:
        api("PUT", f"users/{q(d.key)}", {"enabled": True}, quiet=True)
    api("PUT", f"limits/{q(T.boris)}", {"quota_gb": ""})
    for d in pool:
        d.kick(False)
        api("DELETE", f"users/{q(d.key)}", quiet=True)
        d.down()


def restmix():
    """Копия поверх другого состава: устройства с тех пор отделили и пустили «Напрямую»; только настройки, без файлов серверов."""
    b = api("GET", "backup")
    full = {"backup": b, "server": True, "server_wg": True, "server_socks": True}
    x = T.bo[1]
    x.kick()
    api("POST", f"devices-detach/{q(x.key)}")
    api("PUT", f"clients/{q(x.key)}", {"outbound": "direct"})
    res(settle([x], D, 40) is not None, "the router detached from the blocked client goes Direct")
    change("a copy where it is the blocked client's device, restored over that", [x], lambda: api("POST", "restore", full), D, NONE, secs=90)
    g = state()["groups"].get(T.boris) or {}
    res(x.key in (g.get("devices") or []), "…and it is his device again", len(g.get("devices") or []))
    whole("after that")
    # устройство, которого в копии нет, — на сервере, а копия — без файлов серверов
    k = api("POST", f"devices/{q(T.boris)}", {"name": "Late", "proto": "wg"})["public_key"]
    late = Dev("latewg", "wg").start(k)
    time.sleep(3)
    t0 = time.time()
    r = api("POST", "restore", {"backup": b})
    time.sleep(8)
    row = next((c for c in state()["clients"] if c["public_key"] == k), None)
    note(f"settings only, a device the copy doesn't know: {'its row ' + str((row or {}).get('policy', {}).get('outbound')) + ', of a client: ' + str(bool((row or {}).get('client')))}; "
         f"its traffic after: {tally(seen.of({'latewg'}, t0 + 5))[:200]}; answer {str(r)[:160]}")
    api("DELETE", f"users/{q(k)}", quiet=True)
    late.down()
    # в копии есть устройства, которых на сервере уже нет: только настройки
    k2 = api("POST", f"devices/{q(T.boris)}", {"name": "Gone", "proto": "wg"})["public_key"]
    b2 = api("GET", "backup")
    api("DELETE", f"users/{q(k2)}")
    api("POST", "restore", {"backup": b2})
    time.sleep(6)
    whole("settings only, the copy has a device that the server hasn't")
    api("POST", "restore", full)
    settle(T.iv, E1, 90)
    whole("after the whole copy")
    x.kick(False)


def killp():
    """Панель убита (SIGKILL) посреди дела; устройства стучатся всё это время."""
    prep_new()
    n = max(6, int(os.environ.get("N", "8")) * 2)
    R = random.Random(7)
    viol, took, notes = [], [], collections.Counter()
    for i in range(n):
        what = ("add", "detach", "join", "proto", "delete", "addmany")[i % 6]
        tag = f"k{i}{int(time.time()) % 100000}"
        d = None
        if what in ("detach", "proto", "delete"):
            d, _ = fast_vpn(tag, "wg", lambda c: api("POST", f"devices/{q(T.boris)}", {"name": f"K{i}", "proto": "wg"}))
        elif what == "join":
            k = api("POST", "users", {"name": f"Guest{i}", "proto": "wg"})["public_key"]
            api("PUT", f"clients/{q(k)}", {"outbound": "block"})
            time.sleep(7)       # правила гостя стоят
            d = Dev(tag, "wg", fast=True).start(k)
            time.sleep(1)
        req = {"add": ("POST", f"devices/{q(T.boris)}", {"name": f"K{i}", "proto": "awg"}), "addmany": ("POST", "users", {"name": f"Many{i}", "devices": [{"name": "a", "proto": "awg"}, {"name": "b", "proto": "wg"}, {"name": "c", "proto": "socks"}]}),
               "detach": d and ("POST", f"devices-detach/{q(d.key)}", {}), "proto": d and ("PUT", f"device-proto/{q(d.key)}", {"proto": "awg"}),
               "delete": d and ("DELETE", f"users/{q(d.key)}", None), "join": d and ("POST", f"devices/{q(T.boris)}", {"from": d.key})}[what]
        a = Api()
        a("GET", "state")
        got = {}

        def go():
            try:
                got["r"] = a(*req)
            except Exception as e:  # noqa: BLE001
                got["e"] = str(e)[:80]
        t0 = time.time()
        th = threading.Thread(target=go)
        th.start()
        time.sleep(R.choice((0.0, 0.01, 0.02, 0.04, 0.08, 0.15, 0.3, 0.6)))
        sh("docker", "kill", "awg-router")
        th.join()
        time.sleep(1.5)
        sh("docker", "start", "awg-router")
        api.op = None
        state()
        ok = settle(T.iv, E1, 120)
        took.append(ok)
        time.sleep(4)
        notes[f"{what}:{'answered' if 'r' in got else 'cut'}"] += 1
        now = bad(T.bo, NONE, t0) + bad(T.iv, E1, t0) + (bad([d], NONE, 0) if d else [])
        viol += now
        now and note(f"past at {i} «{what}»: {[(e[1], e[2], round(e[0] - t0, 2)) for e in now][:8]} s from the request")
        if not whole(f"the panel killed in the middle of «{what}» ({'answered' if 'r' in got else 'cut'})"):
            notes["not whole"] += 1
        if d:
            d.kick(False)
            for k in {d.key, (got.get("r") or {}).get("public_key") or d.key}:
                api("DELETE", f"users/{q(k)}", quiet=True)
            d.down()
        rows = state()["clients"]
        for c in rows:
            if re.match(r"(K|Many|Guest)\d+", c.get("name") or "") or re.match(r"K\d+$", c.get("device") or ""):
                api("DELETE", f"users/{q(c['public_key'])}", quiet=True)
    res(not viol and None not in took, f"the panel killed in the middle of a deed ×{n}: nothing past", f"past {len(viol)} {tally(viol)[:300]}; back in {took}; {dict(notes)}")


def spd():
    """Предел скорости клиента, пока панель каждые 3 с ставит очереди заново (добавляют и удаляют клиентов)."""
    who = T.iv
    c = api("GET", f"users/{q(who[2].key)}/config")
    arg = {who[2].ns: {"addr": f"{who[2].host}:{c['port']}", "cred": (c["login"], c["password"])}}
    for d in who:
        d.halt()
    for lim in (20, 2):
        api("PUT", f"limits/{q(T.ivan)}", {"rate_down": lim, "rate_up": lim})
        api("PUT", "server", {"shaping": {"down": 500, "up": 500}, "wg": {"shaping": {"down": 500, "up": 500}}, "confirm": True}, quiet=True)
        time.sleep(3)
        for ds in (who[:1], who[:2], who):
            for churn in (False, True):
                out, end = {}, time.time() + 24
                th = [threading.Thread(target=pull, args=(d.ns, 24, out), kwargs=arg.get(d.ns, {})) for d in ds]
                [x.start() for x in th]
                k = 0
                while churn and time.time() < end - 2:
                    r = api("POST", "users", {"name": f"Churn{k}", "proto": ("awg", "wg")[k % 2]}, quiet=True)
                    time.sleep(1.5)
                    r and api("DELETE", f"users/{q(r['public_key'])}", quiet=True)
                    time.sleep(1.5)
                    k += 1
                [x.join() for x in th]
                total = sum(out.values())
                res(total <= 1.15 * lim and total >= 0.55 * lim, f"speed limit {lim} Mbit/s, {'+'.join(d.proto for d in ds)}{', queues remade every 1.5 s' if churn else ''}", f"{round(total, 2)} = {[out[d.ns] for d in ds]}")
    api("PUT", f"limits/{q(T.ivan)}", {"rate_down": "", "rate_up": ""})
    api("PUT", "server", {"shaping": {}, "wg": {"shaping": {}}, "confirm": True}, quiet=True)
    for d in who:
        d.start()
    settle(who, E1, 60)


def killj():
    """«мимо» у killp в «Из клиентов»: гость с «Блокировать» — правила встали, проверено; потом join, панель убита; когда именно пришло мимо."""
    prep_new()
    n = max(8, int(os.environ.get("N", "8")))
    for how in ("not killed", "killed"):
        viol, tail, early = [], [], []
        for i in range(n):
            p = ("wg", "awg")[i % 2]
            tag = f"j{how[0]}{i}{int(time.time()) % 100000}"
            k = api("POST", "users", {"name": f"Guest{i}", "proto": p})["public_key"]
            api("PUT", f"clients/{q(k)}", {"outbound": "block"})
            t_put = time.time()
            d = Dev(tag, p, fast=True).start(k)
            time.sleep(6)
            early += [round(e[0] - t_put, 2) for e in bad([d], NONE, 0)]        # до своего прохода правила гостя ещё не стоят — это не «Из клиентов»
            t0, box = time.time(), {}

            def go():
                try:
                    box["r"] = Api()("POST", f"devices/{q(T.boris)}", {"from": d.key})
                except Exception as e:  # noqa: BLE001
                    box["e"] = str(e)[:60]
            th = threading.Thread(target=go)
            th.start()
            time.sleep((0.0, 0.05, 0.1, 0.2, 0.3, 0.5, 0.8, 1.2)[i % 8])
            t1 = time.time()
            if how == "killed":
                sh("docker", "kill", "awg-router")
                th.join()
                time.sleep(1.5)
                sh("docker", "start", "awg-router")
                api.op = None
                state()
            th.join()
            settle(T.iv, E1, 120)
            time.sleep(4)
            v = bad([d], NONE, t0)
            viol += v
            if v:
                row = next((c for c in state()["clients"] if c["public_key"] == d.key), {})
                tail.append(f"{p}: {[round(e[0] - t1, 2) for e in v][:6]} с от убийства, {'ответила' if 'r' in box else 'нет ответа'}, теперь {row.get('policy', {}).get('outbound')}")
            d.kick(False)
            api("DELETE", f"users/{q(d.key)}", quiet=True)
            d.down()
        res(not viol, f"«From clients» of a blocked guest, the panel {how} ×{n}: nothing past", f"past {len(viol)} {tally(viol)[:200]}; {tail[:8]}; before the join, after his own PUT: {early[:12]}")


def alive_peers(p):
    """Кого работающий сервер пускает сейчас: {ключ: адреса} — спрошено у интерфейса, а не у панели."""
    dev = "awg0" if p == "awg" else "awgw0"
    for name in ["", *sh("docker", "ps", "--format", "{{.Names}}", check=False).stdout.split()]:
        pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", name, check=False).stdout.strip() if name else ""
        for tool in ("awg", "wg"):
            for pre in ([["docker", "exec", name], ["docker", "exec", "awg-router", "nsenter", "-t", pid, "-n"], ["nsenter", "-t", pid, "-n"]] if name else [[]]):
                try:
                    r = sh(*pre, tool, "show", dev, "allowed-ips", check=False)
                except OSError:
                    continue
                if r.returncode == 0 and r.stdout.strip():
                    return {x.split()[0]: x.split()[1] for x in r.stdout.splitlines() if len(x.split()) > 1}
    return None


def killsync():
    """Панель убита между записью файла сервера и командой работающему серверу: удалённый, отключённый и прежний ключ живут дальше — сколько и куда ходят."""
    prep_new()
    note(f"live peers seen: awg {len(alive_peers('awg') or [])}, wg {len(alive_peers('wg') or [])}")
    n = max(8, int(os.environ.get("N", "8")))
    import random as _r
    R = _r.Random(5)
    for what in ("delete", "off", "proto"):
        for p in ("wg", "awg"):
            left, past, cut, first = 0, [], 0, None
            for i in range(n):
                tag = f"s{what[0]}{p[0]}{i}{int(time.time()) % 100000}"
                d, _ = fast_vpn(tag, p, lambda c: api("POST", f"devices/{q(T.boris)}", {"name": f"S{i}", "proto": p}))
                time.sleep(1.5)
                req = {"delete": ("DELETE", f"users/{q(d.key)}", None), "off": ("PUT", f"users/{q(d.key)}", {"enabled": False}), "proto": ("PUT", f"device-proto/{q(d.key)}", {"proto": "awg" if p == "wg" else "wg"})}[what]
                a = Api()
                a("GET", "state")
                got = {}

                def go():
                    try:
                        got["r"] = a(*req)
                    except Exception as e:  # noqa: BLE001
                        got["e"] = str(e)[:60]
                conf = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router", check=False).stdout.strip()
                th = threading.Thread(target=go)
                th.start()
                time.sleep((2 + i * 60 / n) / 1000 if what != "proto" else (10 + i * 180 / n) / 1000)
                try:
                    os.kill(int(conf), 9)
                except (ValueError, OSError) as e:
                    note(f"kill: {e}")
                th.join()
                time.sleep(1)
                sh("docker", "start", "awg-router", check=False)
                api.op = None
                state()
                settle(T.iv, E1, 120)
                t1 = time.time()
                time.sleep(6)
                live = alive_peers(p) or {}
                row = next((c for c in state()["clients"] if c["public_key"] == d.key), None)
                cut += "e" in got
                gone = row is None or not row.get("enabled")
                if gone and d.key in live:
                    left += 1
                    v = bad([d], NONE, t1)
                    past += v
                    first = first or f"{'cut' if 'e' in got else 'answered'}, in the panel: {'no such device' if row is None else 'off'}, {len(v)} past in 6 s"
                d.kick(False)
                api("POST", "users", {"name": f"Heal{i}", "proto": p}, quiet=True)          # любая правка того же сервера — команда ему целиком
                for c in state()["clients"]:
                    if c["public_key"] == d.key or re.match(r"(Heal|S)\d+$", c.get("name") or "") or re.match(r"S\d+$", c.get("device") or ""):
                        api("DELETE", f"users/{q(c['public_key'])}", quiet=True)
                d.down()
            res(not left, f"the panel killed in the middle of «{what}» ({p}) ×{n}, cut {cut}: the server lets in only those the panel shows", f"still let in {left}; past {len(past)} {tally(past)[:160]}; {first}")


def panel_kill():
    pid = sh("docker", "inspect", "-f", "{{.State.Pid}}", "awg-router", check=False).stdout.strip()
    try:
        os.kill(int(pid), 9)
    except (ValueError, OSError) as e:
        note(f"kill: {e}")


def panel_up():
    time.sleep(1.5)
    sh("docker", "start", "awg-router", check=False)
    api.op = None
    return state()


def in_step(p):
    """Кого пускает сервер — те же, кого показывает панель включёнными; → (лишние, недостающие) по ключам."""
    live = set(alive_peers(p) or {})
    want = {c["public_key"] for c in state()["clients"] if c["proto"] == p and c["enabled"]}
    return [k[:6] for k in live - want], [k[:6] for k in want - live]


def killrest():
    """Панель убита посреди восстановления копии (со всеми серверами): никто не пошёл мимо, никто не остался закрытым, серверы и панель согласны."""
    prep_new()
    full = {"backup": api("GET", "backup"), "server": True, "server_wg": True, "server_socks": True}
    n = max(8, int(os.environ.get("N", "8")))
    for d in T.iv[:2] + T.bo:
        d.kick()
    viol, shut, apart, seen_, ev = [], [], [], collections.Counter(), collections.Counter()
    for i in range(n):
        late = api("POST", f"devices/{q(T.boris)}", {"name": f"L{i}", "proto": ("wg", "awg")[i % 2]})["public_key"]
        time.sleep(1.5)
        got, a = {}, Api()
        a("GET", "state")

        def go():
            try:
                got["r"] = a("POST", "restore", full)
            except Exception as e:  # noqa: BLE001
                got["e"] = str(e)[:80]
        t0 = time.time()
        th = threading.Thread(target=go)
        th.start()
        time.sleep((0.02, 0.05, 0.1, 0.2, 0.3, 0.45, 0.6, 0.8, 1.0, 1.3, 1.7, 2.2)[i % 12])
        panel_kill()
        th.join()
        st = panel_up()
        ok = settle(T.iv, E1, 60)
        time.sleep(5)
        viol += bad(T.iv, E1, t0) + bad(T.bo, NONE, t0)
        seen_["answered" if "r" in got else "cut"] += 1
        ev.update({m for m in re.findall(r"ev\.restore\w*", json.dumps(st.get("events") or api("GET", "events", quiet=True) or ""))})
        if ok is None:
            shut.append((i, "answered" if "r" in got else "cut"))
            api("POST", "restore", full, quiet=True)
            settle(T.iv, E1, 90)
        for p in ("awg", "wg"):
            x = in_step(p)
            if x != ([], []):
                apart.append((i, p, x))
        api("DELETE", f"users/{q(late)}", quiet=True)
        time.sleep(1)
    res(not viol, f"the panel killed in the middle of a restore ×{n}: nothing past", f"past {len(viol)} {tally(viol)[:300]}; {dict(seen_)}")
    res(not shut, "…the client with an exit is back on it by itself within 60 s", f"not back: {shut}; said: {dict(ev)}")
    res(not apart, "…the servers let in those the panel shows", str(apart)[:400])
    api("POST", "restore", full)
    settle(T.iv, E1, 90)
    whole("after the restores")
    for d in T.iv[:2] + T.bo:
        d.kick(False)


def killon():
    """«+ Добавить» с «Включить» выключенному протоколу, панель убита посреди: сервер работает — и клиент есть; нет клиента — порт не слушает никто."""
    prep_new()
    n = max(6, int(os.environ.get("N", "8")))
    for p in ("wg", "awg"):
        viol, odd, seen_ = [], [], collections.Counter()
        for i in range(n):
            setp(p, False)
            time.sleep(2)
            was = {c["public_key"] for c in state()["clients"]}
            got, a, t0 = {}, Api(), time.time()
            a("GET", "state")

            def go():
                try:
                    got["r"] = a("POST", f"devices/{q(T.boris)}", {"name": f"O{i}", "proto": p, "turn_on": [p]})
                except Exception as e:  # noqa: BLE001
                    got["e"] = str(e)[:80]
            th = threading.Thread(target=go)
            th.start()
            time.sleep((0.05, 0.2, 0.5, 0.9, 1.4, 2.0, 3.0, 4.5)[i % 8])
            panel_kill()
            th.join()
            panel_up()
            time.sleep(12)
            st = state()
            new = [c for c in st["clients"] if c["public_key"] not in was]
            on = ((st.get("servers") or {}).get(p) or "?")
            seen_[f"{'answered' if 'r' in got else 'cut'}: server {on}, device {'yes' if new else 'no'}"] += 1
            viol += bad(T.iv, E1, t0) + bad(T.bo, NONE, t0)
            if on == "on" and in_step(p) != ([], []):
                odd.append((i, in_step(p)))
            for c in new:
                api("DELETE", f"users/{q(c['public_key'])}", quiet=True)
            setp(p, True)
            settle([d for d in T.iv if d.proto == p], E1, 60)
        res(not viol and not odd, f"«+ Add» with «Turn on» ({p}), the panel killed in the middle ×{n}: nothing past, the server and the panel agree", f"past {len(viol)} {tally(viol)[:200]}; {odd}; {dict(seen_)}")


def rest6():
    """Пауза 6 минут: средняя скорость выхода за 5 минут успевает забыть прошлую загрузку."""
    time.sleep(360)


def thin2():
    """Э1.06 по порядку: какая по счёту загрузка медленная и что с ней через 5–9 и 9–20 с."""
    sox()
    d = T.iv[0]
    for x in T.iv:
        x.halt()
    api("PUT", f"clients/{q(T.ivan)}", {"outbound": f"up:{T.sx}"})
    time.sleep(6)
    d.kick()
    got = []
    for page in (True, False):
        for i in range(30):
            box = {}
            th = threading.Thread(target=lambda b=box: b.update(nt(d.ns, "down", SITE, "1", "14", "5")))
            th.start()
            if page:
                nx(d.ns, sys.executable, "-I", "-c", PAGE, SITE, "30", "100000", check=False)
            th.join()
            got.append(round(box.get("mbps", -1)))
            time.sleep(0.7)
        res(min(got[-30:]) >= max(got[-30:]) / 4, f"30 downloads in a row, {'each beside a page' if page else 'alone'}: none is slow", f"in order: {got[-30:]}")
    d.kick(False)
    api("PUT", f"clients/{q(T.ivan)}", {"outbound": T.up1})
    for x in T.iv:
        x.start()
    settle(T.iv, E1, 60)

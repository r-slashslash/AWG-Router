# ВРЕМЕННЫЕ сценарии исправлений Я, чат 3в: окно и сроки клиента, скорость в списке (исполняется в dv.py; помощники — yb.py, yp.py, yh.py)
def wput(path, body):
    """Запрос окна: ответ или текст отказа (прежний код отказывал правилам без «По умолчанию»)."""
    try:
        return api("PUT", path, body)
    except RuntimeError as e:
        return mask(str(e))[-90:]


def wwin():
    """Я1а.05, 06: окно открыто на компьютере, выход тем временем выбрали с телефона; «Сохранить» окна — то, что шлёт его страница."""
    d = hnew("win", "awg")
    c = f"clients/{q(d.key)}"
    settle([d], D, 40)
    for what, phone, w in (("an exit", {"outbound": T.up1}, E1), ("Block", {"outbound": "block"}, NONE), ("own rules", {"outbound": T.up1, "rules_mode": "custom", "rules": T.rules}, GL),
                           ("balancing", {"balance": [T.e1.uid], "balance_fb": "block", "outbound": T.up1, "rules_mode": "inherit"}, E1)):
        api("PUT", c, phone)
        a = settle([d], w, 40)
        t0 = time.time()
        r = wput(c, {"who": d.key, "note": f"n {what}"})
        time.sleep(14)                          # полный проход и ещё немного: дорога не сменилась
        b = settle([d], w, 5)
        p = hrow(d.key)["policy"]
        res(a is not None and b is not None, f"{what} chosen on the phone, a note saved in the old window — the way stays", f"{r}; {a}s, {b}s; {p['outbound']} {p['rules_mode']} rules {len(p['rules'])} note «{p['note']}»; {span(past_all(t0))}")
    api("PUT", c, {"outbound": "inherit", "rules_mode": "inherit"})
    settle([d], D, 40)
    # «По умолчанию» — с телефона, окно правила сохраняет правила; и наоборот: одно «По умолчанию» правил не трогает
    was = state()["routing"]
    rules = [{"lists": [T.lip], "outbound": T.up2, "enabled": True}]
    api("PUT", "routing", {"default": T.up1})
    a = settle([d], E1, 40)
    r = wput("routing", {"rules": rules})
    b = settle([d], W_("E1", r=["E2"]), 40)
    now_ = state()["routing"]
    res(a is not None and b is not None and now_["default"] == T.up1 and len(now_["rules"]) == 1, "Default chosen on the phone, a rule saved in the old window — Default stays, the rule works", f"{r}; {a}s, {b}s; {now_['default']}")
    wput("routing", {"default": "direct"})
    b = settle([d], W_("D", r=["E2"]), 40)
    now_ = state()["routing"]
    res(b is not None and now_["default"] == "direct" and len(now_["rules"]) == 1, "Default alone — the rules and their lists stay", f"{b}s; rules {len(now_['rules'])}, lists {len(state()['lists'])}")
    api("PUT", "routing", {"default": was["default"], "rules": was["rules"]})
    # одна скорость — срок и лимит на месте
    soon = int(time.time()) + 9 * 86400
    api("PUT", f"limits/{q(d.key)}", {"expires": soon, "quota_gb": 50})
    wput(f"limits/{q(d.key)}", {"who": d.key, "rate_down": 20})
    L = hrow(d.key)["limits"]
    res((L["expires"], L["quota"], L["rate_down"]) == (soon, 50 * 2 ** 30, 20), "only the speed — the date and the limit stay", L)
    hdrop(d)


def wtwo():
    """Я6б.04 у клиента из двух устройств на одном сервере: лимит подняли, пока сервер перезапускается."""
    for p in ("awg", "wg"):
        cid, ks = new_client(f"Two{p}", [("A", p), ("B", p)])
        rows, stuck = [], 0
        for w in (0.0, 0.3, 0.8, 1.5):
            api("PUT", f"limits/{q(cid)}", {"expires": int(time.time()) - 5})
            for _ in range(30):
                time.sleep(1)
                if not any(hrow(k)["enabled"] for k in ks):
                    break
            th = threading.Thread(target=bounce, args=(p,))
            th.start()
            time.sleep(w)
            a = wput(f"limits/{q(cid)}", {"expires": None})
            th.join()
            wup(p)
            time.sleep(25)
            on = [hrow(k)["enabled"] for k in ks]
            rows.append(f"+{w}s: {a} → after 25 s {on}, auto_off {hrow(ks[0])['limits']['auto_off']}")
            if not all(on):
                stuck += 1
                api("PUT", f"users/{q(cid)}", {"enabled": True})
        res(not stuck, f"{p}: two devices on one server, the date is taken off while it restarts — both are on again by themselves", f"stuck {stuck} of 4")
        for x in rows:
            print("   ", x)
        api("DELETE", f"users/{q(cid)}")


def wnow():
    """Я0.01, Я11а.35: качают телефон (AmneziaWG) и роутер (WireGuard) — скорость есть у обоих; один сервер выключили — у другого остаётся."""
    hsink()
    ds = [of_p(p, T.iv)[0] for p in ("awg", "wg")]
    [d.halt() for d in ds]

    def ask():
        state()
        base = f"http://127.0.0.1:{env('PANEL_PORT')}{env('PANEL_BASE_PATH')}/api/state"
        with api.op.open(urllib.request.Request(base, headers={"X-Speeds": "1"}), timeout=30) as f:
            return json.loads(f.read()).get("speeds") or {}

    def view():
        ask()
        time.sleep(4)
        s = ask()
        return [round(s[d.key][0] * 8 / 1e6) if d.key in s else None for d in ds]

    def load():
        return [subprocess.Popen(["ip", "netns", "exec", d.ns, f"{W}/nt", "down", SITE, "2", "120", "0"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) for d in ds]
    ps = load()
    time.sleep(8)
    a = view()
    res(all(a), "both download — both have a speed in the list", f"AmneziaWG {a[0]}, WireGuard {a[1]} Mbit/s")
    for n, (p, f) in enumerate((("awg", "awg_on"), ("wg", "on"))):
        put(pbody(p, {f: False}))
        time.sleep(8)
        b = view()
        res(b[n] is None and bool(b[1 - n]), f"{p} is switched off — no speed at its client, the other has it", b)
        put(pbody(p, {f: True}))
        wup(p)
        for _ in range(40):                     # интерфейс есть, а проход ещё не видел сервера: конфиг его клиента — «не найден»
            if state()["servers"][p] == "on":
                break
            time.sleep(1)
        [x.kill() for x in ps]
        for d in ds:
            d.start()
        note(f"{p} on again: {settle(ds, E1, 90)}s")
        [d.halt() for d in ds]
        ps = load()
        time.sleep(8)
    t0 = time.time()
    n = [ask() and None or time.sleep(1) for _ in range(5)]
    note(f"six answers with speeds took {round(time.time() - t0 - len(n), 2)}s")
    [x.kill() for x in ps]
    [d.start() for d in ds]
    settle(ds, E1, 60)


def wpro():
    """Я6б.10: сменили протокол — «подключился впервые» не повторяется; сменили до первого подключения — приходит."""
    t0 = time.time()
    d = hnew("pro", "awg")
    settle([d], D, 40)
    time.sleep(12)
    n1 = sum(e[1] == "ev.client_first" for e in evs_of(t0))
    d.halt()
    key = api("PUT", f"device-proto/{q(d.key)}", {"proto": "wg"})["public_key"]
    d.key = ""
    d.down()
    e = Dev("pro2", "wg").start(key)
    e.key = key
    settle([e], D, 40)
    time.sleep(12)
    n2 = sum(x[1] == "ev.client_first" for x in evs_of(t0))
    r = api("POST", "users", {"name": "later", "proto": "awg"})
    key = api("PUT", f"device-proto/{q(r['public_key'])}", {"proto": "wg"})["public_key"]
    f = Dev("pro3", "wg").start(key)
    f.key = key
    settle([f], D, 40)
    time.sleep(12)
    n3 = sum(x[1] == "ev.client_first" for x in evs_of(t0))
    res((n1, n2, n3) == (1, 1, 2), "«connected for the first time» — once a client", f"first {n1}, another protocol {n2}, another protocol before the first time {n3}")
    hdrop(e, f)

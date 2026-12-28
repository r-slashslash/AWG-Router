"""Держит ли тест: по одной поломке на защиту части 6б (клиенты). python3 -I mut6b.py <код> <потоков> <файл итога> [--all] [--shard=k/n] [имена]"""
import collections, concurrent.futures as cf, os, shutil, subprocess, sys, tempfile
CODE, J, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SHARD = next((tuple(map(int, a[8:].split("/"))) for a in sys.argv if a.startswith("--shard=")), (0, 1)); REST = [a for a in sys.argv[4:] if a != "--all" and not a.startswith("--shard=")]; ALL = "--all" in sys.argv; ONLY = set(REST)
G,L,TR,SH,SP,SL,TC,QR,CL,U,A,CK,EN,JC,JD,JS="app/groups.py","app/limits.py","app/traffic.py","app/shaping.py","app/engine/speed.py","app/engine/split.py","app/tcread.py","app/qr.py","app/api/clients.py","app/users.py","app/awgserver.py","app/checks.py","app/engine/__init__.py","app/static/js/clients.js","app/static/js/devices.js","app/static/share.js"
M=[
 ("КОНТРОЛЬ",G,'SEP = " · "','SEP  = " · "'),
 # --- groups
 ("g-alive",G,'    return [pk for pk in pks if not (devs.get(pk) or {}).get("gone")]','    return list(pks)'),
 ("g-waits-off",G,'    return bool(d.get("wait") and not d.get("off") and not st["groups"][d["of"]].get("off"))','    return bool(d.get("wait"))'),
 ("g-add-own-rules",G,'    st["clients"].pop(pk, None)\n    st.setdefault("limits", {}).pop(pk, None)\n    drop_shares(st, pk)','    st.setdefault("limits", {}).pop(pk, None)\n    drop_shares(st, pk)'),
 ("g-add-own-limit",G,'    st.setdefault("limits", {}).pop(pk, None)\n    drop_shares(st, pk)','    drop_shares(st, pk)'),
 ("g-add-share",G,'    st.setdefault("limits", {}).pop(pk, None)\n    drop_shares(st, pk)\n','    st.setdefault("limits", {}).pop(pk, None)\n'),
 ("g-detach-hit",G,'            r.pop("quota_hit", None)\n            r.pop("quota_warned", None)\n    if L :=','            pass\n    if L :='),
 ("g-detach-marks",G,'{**L, "quota_done": None, "quota_warned": None, "auto_off": None if d.get("off") else L.get("auto_off")}','{**L}'),
 ("g-detach-wait",G,'    if marks := {k: True for k in ("wait", "late") if d.get(k)}:','    if marks := {}:'),
 ("g-detach-off",G,'        if off:\n            st["groups"][own]["off"] = True\n    return left','    return left'),
 ("g-on-alive",G,'for pk in alive(st, members(st, cid) if pks is None else pks))','for pk in (members(st, cid) if pks is None else pks))'),
 ("g-settle-wait",G,'    if len(pks) > 1 or pks and {"wait", "late"} & (st["devices"].get(pks[0]) or {}).keys():','    if len(pks) > 1:'),
 ("g-settle-share",G,'        drop_shares(st, cid)\n    for k in ("groups", "devices"):','    for k in ("groups", "devices"):'),
 ("g-usage-base",G,'            total[i] += max(0, traffic.total(pk)[i] - (b.get("total") or (0, 0))[i])','            total[i] += traffic.total(pk)[i]'),
 ("g-usage-month",G,'        m0 = b.get("m") if b.get("month") == mk else None','        m0 = b.get("m")'),
 ("g-usage-cid",G,'    for pk in {cid: None, **dict.fromkeys(members(st, cid) if pks is None else pks)}:','    for pk in (members(st, cid) if pks is None else pks):'),
 ("g-view-hist",G,'            if mk < b.get("month", ""):\n                continue\n',''),
 ("g-dev-view",G,'            v[k] = max(0, v[k] - less)','            pass'),
 ("g-rules-gone",G,'    for pk in (cid, *pks):\n        for r, v in traffic.client_rules(pk).items():','    for pk in pks:\n        for r, v in traffic.client_rules(pk).items():'),
 ("g-disk-quota-off",G,'                if str(L.get("auto_off") or "").startswith("quota:"):\n                    lim[pk]["auto_off"] = None\n',''),
 ("g-back-key",G,'if not d.get("key") or pk in (st.get("keys") or {})]','if True]'),
 ("g-back-share",G,'            sh[t]["pk"] = cid\n        else:\n            sh.pop(t)','            sh[t]["pk"] = cid'),
 ("g-check-size",G,'len(ds) > 8 * DEVICES_MAX','False'),
 # --- limits
 ("l-batch-fail",L,'            if pk in done:\n                _warned.pop(pk, None)','            if True:\n                _warned.pop(pk, None)'),
 ("l-hand-on",L,'        if ao and c["enabled"]:\n            p["auto_off"] = None            # клиента включили вручную\n            ao = None\n',''),
 ("l-exp-done",L,'        if expired and L.get("exp_done") != exp:','        if expired:'),
 ("l-exp-off-mark",L,'            if not c["enabled"]:\n                p["exp_done"] = exp\n            elif','            if not c["enabled"]:\n                pass\n            elif'),
 ("l-exp-current",L,'            elif _current(engine, pk).get("expires") != exp:','            elif False:'),
 ("l-warn-once",L,'                and L.get("exp_warned") != exp:','                and True:'),
 ("l-warn-days",L,'exp - now <= WARN_DAYS * 86400','exp - now <= (WARN_DAYS + 1) * 86400'),
 ("l-quota-key",L,'        key = mk if period == "month" else "total"','        key = mk'),
 ("l-quota-warn-once",L,'L.get("quota_warned") != key \\\n','True \\\n'),
 ("l-quota-done",L,'used(period) >= q and L.get("quota_done") != key:','used(period) >= q:'),
 ("l-quota-off-mark",L,'                p["quota_done"] = key\n            elif','                pass\n            elif'),
 ("l-quota-current",L,'            elif cur.get("quota") != q or (cur.get("period") or "month") != period:','            elif False:'),
 ("l-reset-expired",L,'                and not expired and not c["enabled"]:\n            batch.then(pk, True, mark(pk, ("info"','                and not c["enabled"]:\n            batch.then(pk, True, mark(pk, ("info"'),
 ("l-late-raise",L,'        elif not c["enabled"] and not expired and (','        elif False and ('),
 ("l-changed-meanwhile",L,'                    if p.get("auto_off"):\n                        cur["auto_off"] = p["auto_off"]\n                    continue','                    continue'),
 ("l-changed-skip",L,'                        cur["auto_off"] = p["auto_off"]\n                    continue','                        cur["auto_off"] = p["auto_off"]'),
 ("l-first-wait",L,'        if c is None or now - (since or 0) > FIRST_WAIT:','        if c is None:'),
 ("l-first-enabled",L,'        elif c["enabled"] and (c.get("live") or {}).get("handshake"):','        elif (c.get("live") or {}).get("handshake"):'),
 # --- traffic
 ("t-off-zero",TR,'                    if d and d.get("last") != [0, 0]:\n                        d["last"] = [0, 0]\n                        self._dirty = True\n                    continue','                    continue'),
 ("t-socks-live",TR,'                if not live or "rx" not in live:','                if not live:'),
 ("t-first-seen",TR,'                if last is None:\n                    continue            # первое наблюдение — только точка отсчёта','                if last is None:\n                    last = [0, 0]'),
 ("t-reset",TR,'                delta = [cur[i] - last[i] if cur[i] >= last[i] else cur[i] for i in (0, 1)]\n                if not any(delta):\n                    continue\n                self._add_total','                delta = [max(0, cur[i] - last[i]) for i in (0, 1)]\n                if not any(delta):\n                    continue\n                self._add_total'),
 ("t-lost",TR,'            lost[key] -= n\n            if not lost[key]:\n                del lost[key]\n',''),
 ("t-acct-base",TR,'            baseline = not self.acct_synced and not fresh','            baseline = False'),
 ("t-racct-base",TR,'            baseline = not self.racct_synced and not fresh','            baseline = False'),
 ("t-own",TR,'            if pk in own:\n                self._add_total(d, delta, mk)\n',''),
 ("t-own-rec",TR,'        return self.data.setdefault(pk, _rec()) if pk in own else self.data.get(pk)','        return self.data.get(pk)'),
 ("t-sni-pid",TR,'if self.sni.get("pid") == pid else {}','if True else {}'),
 ("t-rule-keep",TR,'            for old in sorted(br)[:-RULE_KEEP]:\n                br.pop(old, None)\n',''),
 ("t-trim",TR,'    if len(months) > KEEP_MONTHS:','    if False:'),
 ("t-fsync",TR,'                    os.fsync(f.fileno())\n',''),
 ("t-join-reset",TR,'            if d and (d.pop("by_out", None), d.pop("by_rule", None)) != (None, None):','            if d and False:'),
 ("t-leave-last",TR,'                self.data[pk] = {**_rec(), "last": d.get("last")}','                self.data[pk] = _rec()'),
 ("t-leave-base",TR,'                self._into(cid, d, base)','                self._into(cid, d, None)'),
 ("t-settle-base",TR,'            if own and base:\n                own["total"], own["months"] = self._after(own, base)\n                self._dirty = True\n',''),
 ("t-replace-last",TR,'                       "last": cur.get(k)}','                       "last": None}'),
 ("t-replace-keep",TR,'            out.update({k: self.data[k] for k in keep if k in self.data and k not in out})\n',''),
 # --- shaping
 ("s-hash-off",SH,'    off = 16 if key == "dst" else 12\n    cmds = [f"qdisc','    off = 12\n    cmds = [f"qdisc'),
 ("s-hash-off2",SH,'    off = 16 if key == "dst" else 12\n    hashed','    off = 12\n    hashed'),
 ("s-one-class",SH,'            out.setdefault(own.get(ip, ip), (own.get(ip), [], caps[ip]))[1].append(ip)','            out.setdefault(ip, (own.get(ip), [], caps[ip]))[1].append(ip)'),
 ("s-ceil-root",SH,'        ceil = min(cap or root, root)\n        cmds += [_class(dev, f"{HANDLE}:1"','        ceil = cap or root\n        cmds += [_class(dev, f"{HANDLE}:1"'),
 ("s-ceil-root2",SH,'            ceil = min(cap or root, root)\n            cmds += [_class(dev, f"{HANDLE}:{top:x}"','            ceil = cap or root\n            cmds += [_class(dev, f"{HANDLE}:{top:x}"'),
 ("s-burst",SH,'    return max(_bytes(ceil) // 100, 65536), max(1514','    return _bytes(ceil) // 100, max(1514'),
 ("s-quantum",SH,'max(1514, min(_bytes(rate) // 10, 60000))','min(_bytes(rate) // 10, 60000)'),
 ("s-subnet",SH,'        if net:\n            subnets.append(','        if False:\n            subnets.append('),
 ("s-ifb-digit",SH,'    if not rest or rest[0].isdigit() or len(IFB_PREFIX + rest) > 15:','    if not rest or len(IFB_PREFIX + rest) > 15:'),
 ("s-split-live",SH,'            if live & set(ips):\n                split','            if True:\n                split'),
 ("s-foreign-root",SH,'        elif q.get("root") and q.get("handle") == HANDLE + ":":','        elif q.get("root"):'),
 ("s-min",SH,'    return float(v) if MIN_MBIT <= v <= MAX_MBIT else None','    return float(v)'),
 ("sp-none",SP,'            log.info("speed limits: client subnet not read (%s) — queues left as they are", e)\n            return None','            nets = []'),
 ("sp-stay",SP,'            return                                   # подсеть входа не прочиталась — очереди как стоят\n','            p = {"roots": {}, "ingress": {}}\n'),
 ("sp-socks-exit",SP,'                 and getattr(r, "kind", "awg") != "socks5"]','                 ]'),
 ("sp-retry",SP,'            return                                   # та же ошибка — не чаще раза в минуту','            pass'),
 ("sp-order",SP,'            if src in ing and src not in ingress:\n                t.ns(["tc", "qdisc", "del", "dev", src, "ingress"], check=False)\n',''),
 ("sp-foreign",SP,'        for dev in ours - set(roots):\n            t.ns(["tc", "qdisc", "del", "dev", dev, "root"], check=False)\n            self._shape.pop(dev, None)\n',''),
 ("sp-half",SP,'                t.ns(["tc", "qdisc", "del", "dev", dev, "root"], check=False)   # не оставлять половину\n',''),
 ("sp-same",SP,'            if dev in ours and self._shape.get(dev) == h:\n                continue\n',''),
 ("sp-noif",SP,'            if dev not in links and dev != t.iface:\n                continue ','            if False:\n                continue '),
 ("sp-ing-noif",SP,'            if ifb not in links or (src not in links and src != t.iface):','            if ifb not in links:'),
 ("sp-ok-event",SP,'                self.event("info", Msg("ev.shaping_ok"))\n','                pass\n'),
 ("sp-clear-ing",SP,'                if src in ing:\n                    t.ns(["tc", "qdisc", "del", "dev", src, "ingress"], check=False)\n                t.ns(["ip", "link", "del", l], check=False)\n        for dev in ours:','                t.ns(["ip", "link", "del", l], check=False)\n        for dev in ours:'),
 # --- split, tcread
 ("sl-low",SL,'        self.low = max(FLOOR, min(1 / n, LOW / rate))','        self.low = FLOOR'),
 ("sl-blind",SL,'            if self.blind >= MISSES:\n                self.part = [1 / len(got)] * len(got)\n',''),
 ("sl-first",SL,'        if last is None or now - last[0] < SHARE_EVERY / 4 or any(b[0] < a[0] for a, b in zip(last[1], got)):','        if last is None:'),
 ("sl-down-first",SL,'        todo.sort(key=lambda x: x[0])\n',''),
 ("sl-stand",SL,'if q.dev in stand}\n','}\n'),
 ("sl-back-whole",SL,'{**{k: (q, q.ceil) for k, (q, _) in now.items()}, **want}','{**want}'),
 ("sl-lock",SL,'        if t is None or not MU.acquire(blocking=False):\n            return                              # проход сейчас ставит очереди — следующая секунда','        MU.acquire()\n        if t is None:\n            return'),
 ("sl-key",SL,'        if key != t.key or rd is None and','        if rd is None and'),
 ("sl-keep-parts",SL,'        self.part = [had.get(a, self.low) for a in at] if had.keys() & set(at) else [1 / n] * n','        self.part = [1 / n] * n'),
 ("sl-quiet",SL,'            return [1 / n] * n if self.quiet >= REST else p','            return p'),
 ("tc-seq",TC,'                if seq == self.seq:','                if True:'),
 ("tc-fresh",TC,'        for fresh in (dev not in self.index, True):','        for fresh in (dev not in self.index,):'),
 ("tc-echo",TC,'self._ask(GETTCLASS, NLM_F_ECHO,','self._ask(GETTCLASS, 0,'),
 # --- QR
 ("qr-ver9",QR,'            head = 4 + (8 if ver <= 9 else 16)','            head = 4 + 8'),
 ("qr-len16",QR,'    put(len(data), 8 if ver <= 9 else 16)','    put(len(data), 8 if ver <= 10 else 16)'),
 ("qr-verinfo",QR,'        if self.ver >= 7:\n            rem','        if self.ver >= 8:\n            rem'),
 ("qr-mask",QR,'                    if best is None or p < best[0]:','                    if best is None or p > best[0]:'),
 ("qr-level",QR,'    for ecl in ("M", "L"):','    for ecl in ("M",):'),
 ("qr-quiet",QR,'def png(text: str | bytes, target: int = 900, border: int = 4)','def png(text: str | bytes, target: int = 900, border: int = 1)'),
 # --- API клиентов
 ("a-moved",CL,'    if isinstance(was := body.get("who"), str) and was != who and groups.is_cid(who) and \\','    if False and \\'),
 ("a-gone-client",CL,'            bad("err.client_gone", 404)\n        old =','            pass\n        old ='),
 ("a-raise-on",CL,'    if enable:\n        _switch(pk, True)\n    engine.trigger()\n    return enable','    engine.trigger()\n    return enable'),
 ("a-raise-hand",CL,'        if not on and ao == "exp" and (exp is None or exp > now):','        if not on and (exp is None or exp > now):'),
 ("a-raise-used",CL,'                (quota is None or groups.used(st, engine.traffic, pk, period) < quota):','                True:'),
 ("a-raise-marks",CL,'            L["quota_done"] = L["quota_warned"] = None','            pass'),
 ("a-rates-only",CL,'        for k, v in (rates or {}).items():      # ограничение скорости: только если пришло\n            if v:\n                L[k] = v\n            else:\n                L.pop(k, None)\n','        for k in ("rate_down", "rate_up"):\n            L.pop(k, None)\n            if (rates or {}).get(k):\n                L[k] = rates[k]\n'),
 ("a-limits-empty",CL,'        if exp is None and quota is None and not L.get("auto_off") and not L.get("rate_down") \\\n                and not L.get("rate_up"):','        if exp is None and quota is None:'),
 ("a-renew-old",CL,'        sh = {k: v for k, v in st.get("shares", {}).items() if v.get("pk") != pk}\n        tok','        sh = dict(st.get("shares", {}))\n        tok'),
 ("a-share-name",CL,'            for k in ("warn_host", "name", "local_hosts"):','            for k in ("warn_host",):'),
 ("a-share-foreign",CL,'    here = {x["public_key"]: x for x in engine.clients if x["public_key"] in pks}','    here = {x["public_key"]: x for x in engine.clients}'),
 ("a-share-off-dev",CL,'    has_key = gives(c) and pk not in off','    has_key = gives(c)'),
 ("a-share-title",CL,'                "name": protos.TITLE[proto(x)] if plain(x) else x["device"],','                "name": x["device"],'),
 ("a-share-out",CL,'"traffic": {k: v for k, v in traf.items() if k != "by_out"},','"traffic": traf,'),
 ("a-share-token",CL,'    return bool(TOKEN_RE.match(token)) and store.peek(','    return store.peek('),
 ("a-out-bal",CL,'{**clbal.drop(old), "outbound": to','{**old, "outbound": to'),
 ("a-out-empty",CL,'            st["clients"].pop(pk, None)                 # «как у всех» без своего и заметки — записи нет (как у put_client)\n            return\n',''),
 ("a-cps-nobody",CL,'    if not any(c["public_key"] == pk for c in engine.clients):\n        bad("err.not_found", 404)\n    body = req.json()\n    entry','    body = req.json()\n    entry'),
 ("a-host-proto",CL,'    if host and host not in engine.srv.host_choices(store.snapshot(), proto):\n        bad("err.bad_value", field="host")','    if False:\n        pass'),
 ("a-login-proto",CL,'        if body.get(k) is not None and proto != "socks":\n            bad("err.bad_value", field=k)','        pass'),
 ("a-dial-socks",CL,'    if dial and proto not in protos.CONFIGS:\n        bad("err.bad_value", field="dial")\n',''),
 ("a-turn-extra",CL,'    if not isinstance(on, list) or any(p not in ps for p in on):','    if not isinstance(on, list):'),
 ("a-ready",CL,'    _ready(pk)                                  # только что добавленное: отделённое раньше правил так и осталось бы отключённым\n',''),
 ("a-proto-dial",CL,'    if dial and new != key and proto in protos.CONFIGS:\n        _dial_now(new, dial)','    if False:\n        pass'),
 ("a-dial-off",CL,'        elif m.get(pk):\n            m[pk] = ""','        else:\n            m.pop(pk, None)'),
 ("a-hand-auto",CL,'        if L and L.get("auto_off"):\n            L["auto_off"] = None\n    store.mutate(fn)\n    engine.trigger()\n\n\n@app.delete','    store.mutate(fn)\n    engine.trigger()\n\n\n@app.delete'),
 ("a-hand-dev",CL,'        L = st.get("limits", {}).get(who) if on or who == pk else None','        L = st.get("limits", {}).get(who)'),
 ("a-del-lists",CL,'    if own:\n        routing.forget_lists(store.mutate(lambda st: routing.drop_unused_lists(st, own)))\n    engine.traffic.forget(pk)','    engine.traffic.forget(pk)'),
 # --- users: клиенты
 ("u-dev-max",U,'                if len(groups.alive(st, mine)) + len(devs) - swap > groups.DEVICES_MAX:\n                    raise UserError(Msg("err.bad_value"))\n',''),
 ("u-hold",U,'            hold = (cp.get("outbound") or "inherit") != "inherit" or cp.get("rules_mode") == "custom"','            hold = False'),
 ("u-hold-rules",U,'            hold = (cp.get("outbound") or "inherit") != "inherit" or cp.get("rules_mode") == "custom"','            hold = (cp.get("outbound") or "inherit") != "inherit"'),
 ("u-add-back",U,'                for t, sc, rows in done:\n                    sc.peers','                for t, sc, rows in ():\n                    sc.peers'),
 ("u-add-undo",U,'                self.e.store.mutate(undo)\n                raise','                raise'),
 ("u-switch-event",U,'            self._write(t, sc, rows)\n            if switched:        # после записи','            if switched:\n                self.e.event("info", Msg("ev.user_enabled" if p.enabled else "ev.user_disabled", name=self._name(rows, pk)))\n            self._write(t, sc, rows)\n            if False:        # после записи'),
 ("u-many-wait",U,'                    wait = {pk for pk in whole[cid] if on and st["devices"][pk].get("wait")}','                    wait = set()'),
 ("u-many-off-dev",U,'whole[cid] = [pk for pk in pks if not on or not st["devices"][pk].get("off")] or pks','whole[cid] = pks'),
 ("u-many-late",U,'                            if pk in lost:\n                                d["late"] = True\n',''),
 ("u-many-other",U,'                    failed = failed or e\n                    continue','                    raise'),
 ("u-dev-wait",U,'            if not (on and d.get("wait")):\n                self.update_client(pk, enabled=on)','            self.update_client(pk, enabled=on)'),
 ("u-dev-off-cl",U,'                    for x in groups.members(st, cid):\n                        if x != pk:\n                            st["devices"][x]["off"] = True','                    pass'),
 ("u-del-last",U,'                who = cid                       # остальные','                pass                       # остальные'),
 ("u-del-lost",U,'                    if p != "awg" and self._proto_server(p) is None:\n                        raise UserError(Msg(SERVER_DOWN[p]))','                    pass'),
 ("u-del-dial",U,'            st.get("dial", {}).pop(pk, None)      # клиента нет — и строк в конфиге: звонить некому\n',''),
 ("u-del-share",U,'            st["shares"] = {k: v for k, v in st.get("shares", {}).items() if v.get("pk") != pk}\n            return left','            return left'),
 ("u-join-group",U,'        if groups.is_cid(groups.of(st, pk)) or pk == cid or','        if pk == cid or'),
 ("u-join-off",U,'            if was[pk] and not now:\n                self.update_client(pk, enabled=False)\n            base','            base'),
 ("u-join-back",U,'                if was[pk] and not now:\n                    self.update_client(pk, enabled=True)\n                raise','                raise'),
 ("u-join-wait",U,'wait=not (now and was[pk]))','wait=False)'),
 ("u-proto-back",U,'                if any(self.load(t)[0].peer(pk) is not None for t in self._servers()):\n                    self._delete(new, quiet=True)\n                    raise','                if any(self.load(t)[0].peer(pk) is not None for t in self._servers()):\n                    raise'),
 ("u-proto-off",U,'                if dev and dev.get("off"):\n                    self.set_device(new, False)             # отключённое отдельно отключено и дальше\n',''),
 ("u-sync-gone",U,'                    if not d.get("gone") and self.read_all:','                    if not d.get("gone"):'),
 ("u-sync-other",U,'                elif on and off and now[pk]["proto"] != "awg":\n                    turn[pk] = False\n',''),
 ("u-sync-autooff",U,'                        if L and L.get("auto_off"):\n                            L["auto_off"] = None ','                        if False:\n                            L["auto_off"] = None '),
 ("u-live-retry",U,'                if not diff or last and last[0] == diff and time.monotonic() - last[1] < LIVE_RETRY:','                if not diff:'),
 ("u-live-off",U,'            if c["enabled"] and not c.get("srv_off"):\n                want','            if c["enabled"]:\n                want'),
 ("u-live-sync",U,'                t.sync(sc)\n            except Exception as e:  # noqa: BLE001\n                log.warning("%s: clients of the running server','                pass\n            except Exception as e:  # noqa: BLE001\n                log.warning("%s: clients of the running server'),
 ("u-conf-nokey",U,'        if not priv:\n            raise UserError(Msg("usr.no_key"))\n',''),
 ("u-conf-wg-cps",U,'self.profile(st, sc, pk, "wg"), p, priv, None, listen)','self.profile(st, sc, pk, "wg"), p, priv, cps.for_client(st.get("cps", {}).get(pk)), listen)'),
 ("u-conf-dial-link",U,'                "link": None if listen else awgserver.vpn_link(','                "link": awgserver.vpn_link('),
 ("u-dial-v6",U,'                        ip = ip if ip and (v6 or ":" not in ip) else ""\n',''),
 ("u-dial-quiet",U,'                        if p.enabled and dict(p.extra).get("PersistentKeepalive"):\n                            quiet.append(p.public_key)\n',''),
 ("u-dial-recall",U,'                            recall.append((p.public_key, ep))','                            pass'),
 ("u-dial-clear",U,'                    if not m.get(pk):\n                        m.pop(pk, None)','                    m.pop(pk, None)'),
 ("u-owner-other",U,'            try:\n                if self.load(s, names=False)[0].peer(pk) is not None:\n                    return s\n            except UserError:\n                continue','            if self.load(s, names=False)[0].peer(pk) is not None:\n                return s'),
 # --- конфиг, файл
 ("c-disabled-ip",A,'        out = {p.ip for p in self.peers if p.ip}','        out = {p.ip for p in self.peers if p.ip and p.enabled}'),
 ("c-one-line",A,'    if any(isinstance(v, str) and any(c in v for c in LINE_BREAKS) for v in vals):','    if any(isinstance(v, str) and any(c in v for c in "\\n\\r") for v in vals):'),
 ("c-dial-endpoint",A,'    if not listen:\n        lines.append(f"Endpoint','    if True:\n        lines.append(f"Endpoint'),
 ("c-dial-keep",A,'    ep = endpoint or dict(p.extra).get("Endpoint", "")','    ep = endpoint'),
 ("ck-expires-max",CK,'    if v > limits.EXPIRES_MAX:\n        bad("err.bad_value")\n',''),
 ("ck-expires-bool",CK,'    if isinstance(v, bool):                # true — не «1 января 1970»\n        bad("err.bad_value")\n',''),
 ("ck-rate",CK,'    if not shaping.MIN_MBIT <= v <= shaping.MAX_MBIT:\n        bad(Msg("err.rate"','    if False:\n        bad(Msg("err.rate"'),
 ("e-enforce-listed",EN,'                    limits.enforce(self)        # после таблиц учёта','                    pass        # после таблиц учёта'),
 # --- браузер
 ("j-shown",JC,'      if (!shown(my)) return;\n      if (my.proto === "socks")','      if (my.proto === "socks")'),
 ("j-save-twice",JC,'    if (btn.disabled) return;                    // до трёх запросов подряд: второе нажатие — второй набор (П62)\n',''),
 ("j-dial-empty",JC,'    const calls = dialed(), blank = calls.find((x) => dialEmpty(dialOf(x)));','    const calls = dialed(), blank = null;'),
 ("j-limits-diff",JC,'      if (exp !== (L.expires || null) || q !== oldQ','      if (true || q !== oldQ'),
 ("j-who",JC,'      const rr = await api("PUT", "clients/" + encodeURIComponent(c.id), {\n        who: c.id,\n','      const rr = await api("PUT", "clients/" + encodeURIComponent(c.id), {\n'),
 ("j-wait-off",JC,'${d.enabled || d.wait ? "" : `<span class="tag tag-off">','${d.enabled ? "" : `<span class="tag tag-off">'),
 ("j-renew-ask",JC,'    if (c.share_url && !await ask(t("cl.links_renew_confirm"), { from: renew })) return;\n',''),
 ("jd-enter",JD,'    if ($("#n-save").disabled) return;          // второй Enter','    if (false) return;          // второй Enter'),
 ("jd-delete-ask",JD,'    if (!await ask(t("dv.delete_confirm", { name }), { from: $("#d-delete"), ok: t("btn.delete"), danger: true })) return;\n',''),
 ("jd-access-first",JD,'      if (to === proto) await access(); ','      if (false) await access(); '),
 ("js-dev",JS,'    if (dev !== DEV) return;                     // пока шёл ответ','    if (false) return;                     // пока шёл ответ'),
 ("js-esc",JS,'<bdi>${esc(x.name)}</bdi></button>`).join("")}</div>`;\n  box','<bdi>${x.name}</bdi></button>`).join("")}</div>`;\n  box'),
 ("js-404",JS,'    if (r.status === 404) { ERR = t("share.gone"); D = null; render(); return; }\n',''),
]
FIRST = "s32c s32d s32e s32f s32g s31m p3 yu1 yu2 yu3 yu4 ch5b ch7 ch7b ch8 p1 wg wg2 socks2 f tg texts".split()+"rules core checks cps exit_traffic qr shaping v119 v121d v121e v121g v122 v123 v124 v125 v126_l v126_l2 v126_l3 v126_t v126_u old_files".split()
files = []
for t in FIRST:
    for f in (f"tests/test_v127_{t}.py", f"tests/test_{t}.py"):
        if os.path.exists(f"{CODE}/{f}") and f not in files: files.append(f)
if "--rest" in REST: files = sorted(f"tests/{x}" for x in os.listdir(f"{CODE}/tests") if x.startswith("test_") and x.endswith(".py") and f"tests/{x}" not in files); REST.remove("--rest"); ONLY = set(REST)
if ALL:
    files += sorted(f"tests/{x}" for x in os.listdir(f"{CODE}/tests") if x.startswith("test_") and x.endswith(".py") and f"tests/{x}" not in files)
KILL = collections.Counter()
def one(m):
    name, f, old, new = m
    src = open(f"{CODE}/{f}", encoding="utf-8").read()
    if src.count(old) != 1: return name, f, f"ОШИБКА: место встречается {src.count(old)} раз", ""
    d = tempfile.mkdtemp(prefix="mut-"); os.chmod(d, 0o755)
    try:
        c = d + "/c"
        shutil.copytree(CODE, c, ignore=shutil.ignore_patterns(".git", "audit"), symlinks=True)
        open(f"{c}/{f}", "w", encoding="utf-8").write(src.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "py_compile", f"{c}/{f}"] if f.endswith(".py") else ["node", "--check", f"{c}/{f}"] if f.endswith(".js") else ["bash", "-n", f"{c}/{f}"], capture_output=True, text=True)
        if r.returncode: return name, f, "ОШИБКА: не собирается", r.stderr[-200:].replace("\n", " ")
        for t in sorted(files, key=lambda t: (-KILL[t], files.index(t))):
            env = {**os.environ, "AWGR_PREV_SRC": os.environ.get("PREV", "/home/claude/v126")}
            try: r = subprocess.run([sys.executable, "-m", "unittest", "-f", t.replace("/", ".")[:-3]], cwd=c, capture_output=True, text=True, timeout=600, env=env)
            except subprocess.TimeoutExpired: return name, f, "красный (не кончился)", t
            if r.returncode:
                w = [x for x in r.stderr.splitlines() if x.startswith(("FAIL:", "ERROR:"))]
                sure = True
                for where, want in ((c, True), (CODE, False)):       # не случайность ли: ещё раз на сломанном и на целом коде
                    try: rr = subprocess.run([sys.executable, "-m", "unittest", "-f", t.replace("/", ".")[:-3]], cwd=where, capture_output=True, text=True, timeout=600, env=env)
                    except subprocess.TimeoutExpired: sure = False; break
                    if bool(rr.returncode) != want: sure = False; break
                if not sure:
                    print(f"note mut {name}: {t} red not because of it: {w[:1]}", flush=True); continue
                KILL[t] += 1
                w = [x for x in r.stderr.splitlines() if x.startswith(("FAIL:", "ERROR:"))]
                return name, f, "красный", f"{t}: {w[0] if w else r.stderr[-150:]}".replace("\n", " ")
        return name, f, "ЗЕЛЁНЫЙ", f"{len(files)} файлов"
    finally: shutil.rmtree(d, ignore_errors=True)
if "--apply" in REST:       # поставить одну поломку прямо в код (сетевые тесты)
    for n, f, o, w in M:
        if n in ONLY:
            s = open(f"{CODE}/{f}", encoding="utf-8").read(); assert s.count(o) == 1, n
            open(f"{CODE}/{f}", "w", encoding="utf-8").write(s.replace(o, w)); print("applied", n, f)
    sys.exit()
if "--places" in REST:
    for n, f, o, w in M:
        c = open(f"{CODE}/{f}", encoding="utf-8").read().count(o)
        if c != 1: print(n, f, c)
    print(len(M), "поломок"); sys.exit()
DONE = {x.split("\t")[0] for x in open(OUT, encoding="utf-8")} if os.path.exists(OUT) else set()
todo = [m for i, m in enumerate([m for m in M if not ONLY or m[0] in ONLY]) if i % SHARD[1] == SHARD[0] and m[0] not in DONE]
with cf.ThreadPoolExecutor(J) as p, open(OUT, "a", encoding="utf-8") as o:
    for r in p.map(one, todo):
        print("\t".join(r), file=o, flush=True); print("RESULT mut\t" + "\t".join(r), flush=True)

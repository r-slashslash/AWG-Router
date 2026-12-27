"""Поломки защит части 5: каждая — одна строка; сперва тесты области, --all — потом все файлы до первого красного.
   python3 mut5.py <папка кода> <куда tsv> <номер>/<всего> [--all] [имена…]"""
import glob, os, re, shutil, subprocess, sys, tempfile
A, I, G, S, N, H, U, P, J, W, Y, T, X, C, K, L = ("app/inaddr.py", "app/engine/inports.py", "app/engine/addrs.py", "app/srcaddr.py", "app/srcnet.py", "app/hostnet.py", "app/users.py", "app/api/addrs.py", "app/static/js/addrs.js",
    "app/wginput.py", "app/system.py", "app/engine/routes.py", "app/nftgen.py", "app/ctflush.py", "app/checks.py", "app/engine/__init__.py")
M = [
 # --- inaddr
 ("rec-type", A, "return s[KEY] if isinstance(s.get(KEY), dict) else {}", "return s.get(KEY) or {}"),
 ("port-range", A, "and 0 < v < 65536 else None", "else None"),
 ("port-bool", A, "isinstance(v, int) and not isinstance(v, bool) and", "isinstance(v, int) and"),
 ("own-no-relay", A, "if not relay(st, h) and (p := port(st, h, proto))]", "if (p := port(st, h, proto))]"),
 ("call-no-relay", A, "if h and not relay(st, h)]", "if h]"),
 ("tidy-foreign", A, "got = {p: port(st, h, p) for p in protos.CONFIGS if p in at and port(st, h, p)}", "got = {p: port(st, h, p) for p in protos.CONFIGS if port(st, h, p)}"),
 ("tidy-relay", A, "            if at and relay(st, h):", "            if relay(st, h):"),
 ("tidy-call", A, '            if u["call"] not in ok:', "            if False:"),
 ("fib-local", A, ' fib daddr type local"', '"'),
 ("fib-wan", A, 'fib saddr oifname "{wan}" dnat ip to {main}', 'dnat ip to {main}'),
 ("second-line", A, 'return [f"{same} {note}"] if e.addr == main else [f"{via}:{e.to} {note}", f"{same} {note}"]', 'return [f"{same} {note}"] if e.addr == main else [f"{via}:{e.to} {note}"]'),
 ("named-first", A, 'key=lambda e: (e.addr == ANY, e.addr.startswith("!"), e)', "key=lambda e: (e.addr != ANY, e)"),
 ("skip-clients", A, "    if skip and out:", "    if False:"),
 ("before-docker", A, "PRIO, PRIO_OUT = -105, 95", "PRIO, PRIO_OUT = -95, 95"),
 ("snat-early", A, "PRIO, PRIO_OUT = -105, 95", "PRIO, PRIO_OUT = -105, 105"),
 ("drop-flush", A, "    flush(was, local_v4())\n", "    pass\n"),
 ("drop-knocks", A, "    flush_knocks({(m, p) for m, p, _ in called(text)})\n", "    pass\n"),
 ("drop-dies", A, "    except Exception as e:  # noqa: BLE001 — уход", "    except KeyError as e:  # noqa: BLE001 — уход"),
 ("gate-only-want", A, "and e.to in want and e.port != e.to:", "and e.port != e.to:"),
 ("pairs-any", A, 'at = [e.addr] if e.addr[0] not in (ANY, "!") else', "at = [e.addr] if True else"),
 ("local-no-lo", A, 'if a.get("local") and not a["local"].startswith("127.")]', 'if a.get("local")]'),
 # --- inports
 ("view-relay-err", I, "bad = {} if away else {p", "bad = {p"),
 ("here-ours", I, 'host not in self._addr_rec()["ours"] or', "True or"),
 ("here-face", I, 'or bool((self.addr_rt().get(host) or {}).get("face"))', ""),
 ("vpn-addrs", I, 'return {ip for ip, x in self._host_v4().items() if x.get("dev") in mine}', "return set()"),
 ("facts-fresh", I, "        if not fresh and got and", "        if got and"),
 ("facts-age", I, "FACTS_AGE = 20 ", "FACTS_AGE = 20000 "),
 ("wg-go", I, '        return got == "go"\n', "        return False\n"),
 ("held", I, "                held.add(p)\n                continue", "                continue"),
 ("gated", I, 's["port"] in gated:', "False:"),
 ("busy-other", I, "if busy.get(n, p) != p or any(", "if any("),
 ("busy-same", I, "or any((a, x) == (h, n) and q != p for a, x, q in own):", ":"),
 ("busy-exit", I, 'busy = {p: "exit" for p in rev} | {n', "busy = {n"),
 ("no-wan", I, "        if not dev or not main:\n            return ", "        if False:\n            return "),
 ("host-ifaces", I, 'system.client_ifaces(t) if t.kind == "host" else ()', "system.client_ifaces(t)"),
 ("others-private", I, 'if ip != main and (x.get("dev") == dev or not srcaddr.private(ip)) and', "if ip != main and"),
 ("others-none", I, "        if others:\n", "        if True:\n"),
 ("compare-listing", I, "            if (text, now) != getattr(self, \"_in_put\", None):", "            if text != (getattr(self, \"_in_put\", None) or (None,))[0]:"),
 ("moved", I, "                self._in_moved(was, want, host)\n", ""),
 ("knock-flush", I, "                    inaddr.flush_knocks({(m, p) for m, p, _ in knock})", "                    pass"),
 ("refused-forget", I, "прежняя, если была, стоит\n            self._in_put = None", "прежняя, если была, стоит\n            pass"),
 ("refused-said", I, "            errs |= {(h, p): msg_of(e) for h, _, p in own if servers.get(p)}", "            pass"),
 ("exit-waits", I, 'return bool(u.get("enabled", True)) and (uid in self.rt or uid not in self._up_fail)', "return True"),
 ("called-default", I, " or self.srv.client_host(st))", ")"),
 ("named-face", I, 'return h in host or not (x.get("face") or', "return h in host or not ("),
 ("named-taken", I, 'x.get("face") or getattr(x.get("error"), "key", None) == "addr.taken")', 'x.get("face"))'),
 ("named-domain", I, "        if inaddr.family(h) != 4:\n            return False", "        if False:\n            return False"),
 ("follow-gate", I, "            if {e for e in gone if e.who in protos.CONFIGS}:\n                system.gate_follow()", "            pass"),
 ("off-once", I, '        if getattr(self, "_in_put", None) == ("", ""):\n            return\n', ""),
 ("off-gate", I, "            if {e for e in inaddr.take_off() if e.who in protos.CONFIGS}:\n                system.gate_follow()", "            inaddr.take_off()"),
 ("said-once", I, "sorted(set(errs) - set(old))", "sorted(set(errs))"),
 # --- addrs
 ("slot-free", G, "k = next((n for n in range(1, srcaddr.OUT_HOSTS_MAX + 1) if n not in busy), 0)", "k = len(slots) + 1"),
 ("slots-gone", G, "        for ip in gone:\n            r[\"slots\"].pop(ip)", "        for ip in ():\n            r[\"slots\"].pop(ip)"),
 ("save-lock", G, "        with _REC_LOCK:             # общий", "        if True:             # общий"),
 ("inbound-usable", G, "if a and a == h and srcaddr.usable(a) and", "if a and a == h and"),
 ("inbound-relay", G, " and not inaddr.relay(st, a):", ":"),
 ("wake-retry", G, '            if rt and rt.get("state") == "bad":\n                self.addr_rt().pop(ip, None)', "            pass"),
 ("tick-wakes", G, "            if was and (was[0] != wan or was[1] != host):\n                self.trigger()", "            pass"),
 ("tick-finally", G, "        try:\n            self._addr_places(out_ips, in_ips, wan, host, r)\n        finally:", "        self._addr_places(out_ips, in_ips, wan, host, r)\n        if True:"),
 ("reboot-foreign", G, 'if ip in host and host[ip]["label"] != label_for(r["ours"][ip]):', "if False:"),
 ("gone-state", G, "                rt.pop(ip, None)\n        for ip in [ip for ip in r", "                pass\n        for ip in [ip for ip in r"),
 ("in-to-out", G, 'or (ip in out_ips and (x.get("face") or x.get("inside"))):', "or False:"),
 ("faces", G, "if ip in in_ips and ip not in host and ip in faces:", "if False:"),
 ("faces-pending", G, "if ip in in_ips and ip not in host and faces_pending:", "if False:"),
 ("held-keep", G, "keep = set(want) | held |", "keep = set(want) |"),
 ("inside", G, "if ip in in_ips and (ip in self._addr_inside or", "if False and (ip in self._addr_inside or"),
 ("bad-retry", G, ' < ADDR_BAD_RETRY:\n', ' < 0:\n'),
 ("docker-gw-again", G, '"key", None) == "addr.docker_gw":', '"key", None) == "-":'),
 ("other-dev", G, '                    r["ours"].pop(ip)       # на другом', "                    pass       # на другом"),
 ("answers", G, "            if not was and self._addr_answers(ip):", "            if False:"),
 ("answers-ours", G, "            if not was and self._addr_answers(ip):", "            if self._addr_answers(ip):"),
 ("ever-nowan", G, "                if not ever:\n                    rt[ip]", "                if True:\n                    rt[ip]"),
 ("only-ours", G, '        for ip, dev in list(r["ours"].items()):\n            if ip not in keep:', '        for ip, dev in [(i, x["dev"]) for i, x in host.items()]:\n            if ip not in keep and ip != wan.get("src"):'),
 ("exists-ok", G, ' and "File exists" not in (p.stderr or ""):', ":"),
 ("restore", G, "        self._addr_restore(out_ips + in_ips, host)", "        pass"),
 ("restore-failed", G, 'x.get("state") not in ("ok", "failed"):', 'x.get("state") != "ok":'),
 ("face-probe", G, '            if x.get("face"):\n                continue\n', ""),
 ("gone-said", G, 'self._addr_result(ip, ip in out_ips, {"ok": False, "err": "gone"})', "pass"),
 ("own-path", G, "        if res.get(\"ok\") and outbound and not path:", "        if False:"),
 ("path-differs", G, 'if res.get("ok") and path and x.get("bind_seen") and seen and seen != x["bind_seen"]:', "if False:"),
 ("two-fails", G, 'if x.get("state") == "ok" and x["fails"] < ADDR_FAILS:', "if False:"),
 ("soon", G, '(ADDR_SOON if x.get("fails") else ADDR_RECHECK)', "ADDR_RECHECK"),
 ("down-block", G, "            self.trigger()              # всё через этот адрес — в блок", "            pass              # всё через этот адрес — в блок"),
 ("wan-gone-path", G, 'if ip in host and wan.get("dev") and self.addr_state(ip) != "bad":', "if True:"),
 ("rules-late", G, "            elif not add_only or k in want:", "            elif True:"),
 ("unreachable", G, 'cmd = ["ip", "route", "replace", "unreachable"', 'cmd = ["ip", "route", "replace", "unreachable"'),
 ("src-host", G, '                cmd += ["src", a["ip"]]', "                pass"),
 ("ok-only-route", G, "            if p.returncode == 0:\n                ok.add(k)", "            if True:\n                ok.add(k)"),
 ("net-other-ip", G, 'if n and (n.get("Options") or {}).get("com.docker.network.host_ipv4") != ip:', "if False:"),
 ("gwprio", G, '"EndpointConfig": {"GwPriority": -1000}', '"EndpointConfig": {}'),
 ("default-moved", G, "                    if before and self._ct_default(t) != before:", "                    if False:"),
 ("default-ours", G, 'if ep.get("Gateway") and self._ct_default(t).split(",")[0].split("/", 1)[-1] == ep["Gateway"]:', "if False:"),
 ("nets-unwanted", G, "            if name not in want:\n                self._net_drop", "            if False:\n                self._net_drop"),
 ("uninstall-dev", G, 'if ip in host and host[ip]["dev"] == dev:', "if True:"),
 ("own-src-ok", G, "        if not want or not self.addr_ok(want):", "        if not want:"),
 ("own-src-here", G, "        return want if want in self._host_v4() else None", "        return want"),
 ("view-reverse", G, "                if self.reverse(x):\n                    continue", "                if False:\n                    continue"),
 # --- srcaddr, srcnet, hostnet
 ("out-max", S, "    return out[:OUT_HOSTS_MAX]", "    return out"),
 ("main-own-list", S, 'return m if m in out_hosts_of(st, proto) else ""', "return m"),
 ("in-play", S, "return [p for p in ps if protos.is_on(st, p)] or", "return list(ps) or"),
 ("from-disk-valid", S, "        if o.get(f) == DIRECT and valid(a):", "        if o.get(f) == DIRECT and a:"),
 ("fold-all", S, "return DIRECT if {main(st, p) or SYSTEM for p in in_play(st, ps)} == {a} else v", "return DIRECT if a in {main(st, p) or SYSTEM for p in in_play(st, ps)} else v"),
 ("norm-moved", S, "            if label is not None:\n                moved.append(label)", "            pass"),
 ("norm-bind", S, "        if b != SYSTEM and b not in known:", "        if False:"),
 ("norm-own", S, 'if "own_src" in s and (not s["own_src"] or s["own_src"] not in known):', "if False:"),
 ("private-cgnat", S, '"192.168.0.0/16", "100.64.0.0/10")', '"192.168.0.0/16")'),
 ("usable", S, "return not (ip.is_loopback or", "return not (False and"),
 ("srcnet-bind", N, "return self.do_open(functools.partial(http.client.HTTPSConnection, source_address=(self.src, 0)), req,", "return self.do_open(http.client.HTTPSConnection, req,"),
 ("srcnet-http", N, "return self.do_open(functools.partial(http.client.HTTPConnection, source_address=(self.src, 0)), req)", "return self.do_open(http.client.HTTPConnection, req)"),
 ("srcnet-context", N, "_HTTPS(src, context)", "_HTTPS(src)"),
 ("srcnet-fn-dies", N, "    except Exception:  # noqa: BLE001  — адрес", "    except KeyError:  # noqa: BLE001  — адрес"),
 ("proxy-connect", N, 'if len(line) < 2 or line[0] != "CONNECT" or', "if len(line) < 2 or"),
 ("proxy-src", N, "timeout=30, source_address=(self.src, 0))", "timeout=30)"),
 ("proxy-rest", N, "            if rest:\n                up.sendall(rest)", "            pass"),
 ("v6-flags", H, "if flags & _SKIP_FLAGS or", "if"),
 ("v6-ifaces", H, "p[5].startswith(_SKIP_IFACES) or", ""),
 ("ct-grow-only", H, "            if was < need:", "            if True:"),
 ("ct-buckets", H, 'for name in ("nf_conntrack_max", "nf_conntrack_buckets"):', 'for name in ("nf_conntrack_max",):'),
 ("cpu-gap", H, "if now - self._at < self.MIN_GAP and self._pct is not None:", "if False:"),
 # --- users, api
 ("host-port-list", U, "return own and own in inaddr.listed(st, proto) and inaddr.port(st, own, proto) or port", "return own and inaddr.port(st, own, proto) or port"),
 ("own-host-list", U, "return own if own and own in self.host_choices(st, proto) else None", "return own"),
 ("relay-here", U, "or self._addr_here(host)):", "):"),
 ("relay-new-only", U, "if away and not inaddr.relay(st, host) and (host", "if away and (host"),
 ("ports-foreign", U, "if not isinstance(ports, dict) or set(ports) - set(protos.CONFIGS):", "if not isinstance(ports, dict):"),
 ("port-same-srv", U, "                if n == srv[p]:\n                    continue\n", ""),
 ("port-unasked", U, "(n != old.get(p) or inaddr.relay(st, host)) and (err", "(err"),
 ("port-from-relay", U, "(n != old.get(p) or inaddr.relay(st, host)) and (err", "n != old.get(p) and (err"),
 ("port-twice", U, "if hit and p in out:", "if False:"),
 ("held-port", U, '        if proto != "awg":\n            others |= set(system.awg_held_ports())', "        pass"),
 ("other-any", U, "h != host and (at is None or h not in on)), None)", "h != host and False), None)"),
 ("give-way", U, 'getattr(self.e, "vpn_addrs", lambda: ())()) and not socksbox.give_way(port):', 'getattr(self.e, "vpn_addrs", lambda: ())()):'),
 ("port-v6", U, "        if inaddr.family(host) == 6:\n            return Msg", "        if False:\n            return Msg"),
 ("in-main-guess", P, "    if not main and not extra and host not in mains.values():\n        main = True", "    if False:\n        main = True"),
 ("in-proto", P, "        if pk in known and host != mains.get(p) and host not in choices.get(p, ()):", "        if False:"),
 ("in-known-now", P, "        engine.in_ports_known(store.snapshot())\n", ""),
 ("in-wake", P, "        engine.addrs_wake()             # пересылка", "        pass             # пересылка"),
 ("in-own-host", P, "own = m.get(pk) if m.get(pk) in choices.get(p, ()) else None", "own = m.get(pk)"),
 ("out-known", P, "        a = _known(st, body.get(\"addr\"))", "        a = body.get(\"addr\")"),
 ("out-already", P, "            if k in keys and srcaddr.addr_of(st, o[f], p) == a:\n                continue", "            if False:\n                continue"),
 ("out-inside", P, "            if engine.exit_inside(u) or engine.reverse(u):\n                continue", "            if False:\n                continue"),
 # --- соседи: занятость, ворота, маршрут, уборка записей
 ("taken-connected", W, "or int(x[2].rsplit(\":\", 1)[1], 16):", "or False:"),
 ("taken-lo", W, "return ip.is_unspecified or not ip.is_loopback and (", "return ip.is_unspecified or ("),
 ("taken-docker", W, "/containers/json\") or []:\n            for pt in c.get(\"Ports\") or []:\n                if pt.get(\"Type\") == \"udp\" and pt.get(\"PublicPort\") == port", "/containers/json\") or []:\n            for pt in ():\n                if pt.get(\"Type\") == \"udp\" and pt.get(\"PublicPort\") == port"),
 ("own-ports-problem", W, " or OWN_PORTS.get(port, frozenset()) - {proto}:", ":"),
 ("gate-own", Y, "for p, ms in sorted(inaddr.gate_lines(ports).items()))", "for p, ms in ())"),
 ("gate-chain-left", Y, '            if always or _gate.get("pairs"):', "            if False:"),
 ("direct-live", T, "        if k is None or not self.addr_ok(a):", "        if k is None:"),
 ("direct-ok", T, "        if k is None or not self.addr_ok(a):", "        if not self.addr_ok(a):"),
 ("bind-pending", T, 'self.addr_state(b) not in ("failed", "bad")', "False"),
 ("guard-post-ip", X, 'if post and a.get("nat") == "snat":', "if False:"),
 ("guard-range", X, '    out.append(f"\\t\\tmeta mark {ADDR_LO:#x}-{ADDR_HI:#x} "', '    out.append(f"\\t\\tmeta mark 0x1-0x1 "'),
 ("snat-before", X, "type nat hook postrouting priority srcnat - 1; policy accept;\\n\"\n                   + \"\\n\".join(nat)", "type nat hook postrouting priority srcnat + 2; policy accept;\\n\"\n                   + \"\\n\".join(nat)"),
 ("ct-udp", C, 'todo = [e for e in mine if e["proto"] == socket.IPPROTO_UDP and (e["dst"], e["dport"]) in at]', 'todo = [e for e in mine if (e["dst"], e["dport"]) in at]'),
 ("ct-port", C, 'and (e["dst"], e["dport"]) in at]', "]"),
 ("detect-first", L, "if not self.srv.public_host(self.store.snapshot()):", "if True:"),
 ("detect-v4", L, "ip = str(ipaddress.IPv4Address(str(ip).strip())) if ip else None", "pass"),
 ("restore-keeps", L, "                    if stay is None:\n                        inaddr.drop()", "                    if True:\n                        inaddr.drop()"),
 ("teardown-drop", L, "                    if stay is None:\n                        inaddr.drop()", "                    if False:\n                        inaddr.drop()"),
 # --- окна
 ("js-kept", J, "clients: [...$$(\"#ra-rows input[data-pk]\").filter((i) => i.checked).map((i) => i.dataset.pk), ...kept]", "clients: [...$$(\"#ra-rows input[data-pk]\").filter((i) => i.checked).map((i) => i.dataset.pk)]"),
 ("js-hidden-port", J, "req.ports = Object.fromEntries(PROTO_ALL.filter((p) => R[p]).map((p) => [p, R[p]]));", "req.ports = {};"),
 ("js-main-flag", J, "const req = { host: h, main,", "const req = { host: h,"),
 ("js-main-of", J, "const its = (ps || on).filter((p) => on.includes(p));", "const its = ps || on;"),
 ("js-bad-hidden", J, 'const extra = (A.out || []).filter((x) => x.state !== "bad");', "const extra = A.out || [];"),
 ("js-failed-off", J, '    x.state === "failed" && !sameOut(x.v, selected, ps)]);', "    false]);"),
 ("js-chosen-bad", J, "    out.push([selected, t(\"out.direct_at\"", "    if (false) out.push([selected, t(\"out.direct_at\""),
 ("js-state-err", J, "return Object.keys(inRec(h).err || {}).length ? null : {", "return {"),
 ("js-out-main", J, "if ((x.state !== \"bad\" && mine.includes(x.ip)) || x.ip === cur)", "if (x.state !== \"bad\" || x.ip === cur)"),
 ("js-out-checked", J, "${fixed || (isMain && on) ? \"disabled\" : \"\"}", ""),
 ("js-own-fell", J, "const fell = A.own_src && A.own_now && A.own_now !== A.own_src;", "const fell = false;"),
 ("js-panel-both", J, "if (own.value !== own0) await api(\"PUT\", \"settings\", { own_src: own.value });", ""),
 ("js-home-relay", J, "return h && !inRec(h).relay ? h : sys.seen || sys.ip || \"\";", "return h || sys.seen || sys.ip || \"\";"),
]
M = [m for m in M if m[2] != m[3]]
NEAR = "test_v127_s42 test_v127_s43 test_v125 test_v127_s31j test_v127_s31c test_hostnet test_api test_v127_s31b test_checks test_v126_l3 test_v127_ch5".split()
def run(d, names, t=900):
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    p = subprocess.run([sys.executable, "-m", "unittest", "-f", *names], cwd=d, env=env, capture_output=True, text=True, timeout=t, stdin=subprocess.DEVNULL)
    m = re.search(r"^(?:FAIL|ERROR): (.*)$", p.stderr, re.M)
    return p.returncode, (m.group(1) if m else p.stderr.strip().split("\n")[-1])[:160]
def main():
    if sys.argv[1] == "apply":          # mut5.py apply <поломка> <папка кода>
        _, _, name, code = sys.argv
        for m in M:
            if m[0] == name:
                f = open(f"{code}/{m[1]}", encoding="utf-8").read(); assert f.count(m[2]) == 1; open(f"{code}/{m[1]}", "w", encoding="utf-8").write(f.replace(m[2], m[3])); print("applied", name); return
        sys.exit("нет такой: " + name)
    code, out, part = sys.argv[1], sys.argv[2], sys.argv[3]; full = "--all" in sys.argv; only = [a for a in sys.argv[4:] if a[0] != "-"]
    k, n = map(int, part.split("/"))
    have = {os.path.basename(f)[:-3] for f in glob.glob(code + "/tests/test_*.py")}
    near = ["tests." + x for x in NEAR if x in have]; rest = sorted("tests." + x for x in have if "tests." + x not in near)
    bad = [m[0] for m in M if open(f"{code}/{m[1]}", encoding="utf-8").read().count(m[2]) != 1]
    if bad: print("НЕ ОДНО МЕСТО:", bad, flush=True)
    if part == "0/0": print(len(M), "поломок"); return
    frm = next((a[7:] for a in sys.argv if a.startswith("--from=")), ""); rest = [x for x in rest if x[6:] >= frm]
    todo = [("КОНТРОЛЬ", A, None, None)] * (k == 0 and not only) + [m for i, m in enumerate([m for m in M if not only or m[0] in only]) if i % n == k and m[0] not in bad]
    for name, f, a, b in todo:
        d = tempfile.mkdtemp(); os.chmod(d, 0o755); shutil.copytree(code, d + "/c", ignore=shutil.ignore_patterns(".git", "__pycache__", "audit")); c = d + "/c"
        t2 = f"{c}/tests/test_v127_ch2.py"; s = open(t2, encoding="utf-8").read()      # краснеет от root на машине GitHub и на целом коде
        open(t2, "w", encoding="utf-8").write(s.replace("def test_no_panel_no_names", "def off_no_panel_no_names"))
        if a is not None:
            s = open(f"{c}/{f}", encoding="utf-8").read(); open(f"{c}/{f}", "w", encoding="utf-8").write(s.replace(a, b))
        try:
            rc, x, why = 0, "", ""
            for x in [] if "--rest" in sys.argv else near:
                rc, why = run(c, [x])
                if rc: break
            if rc == 0 and full:
                for x in rest:
                    rc, why = run(c, [x])
                    if rc: break
        except subprocess.TimeoutExpired: rc, why = 1, "не кончился за срок"
        line = f"{name}\t{f}\t{'красный' if rc else 'ЗЕЛЁНЫЙ'}\t{x + ': ' + why if rc else ('все файлы' if full else 'файлы области')}"
        print("MUT " + line, flush=True); open(out, "a").write(line + "\n"); shutil.rmtree(d, True)
if __name__ == "__main__": main()

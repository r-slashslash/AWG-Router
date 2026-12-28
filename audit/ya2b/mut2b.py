"""Держит ли тест: по одной поломке на защиту части 2б (DNS на сервере, свой DNS правила, серверы по имени). python3 -I mut2b.py <код> <потоков> <файл итога> [--all] [--shard=i/n] [имена]"""
import collections, concurrent.futures as cf, os, shutil, subprocess, sys, tempfile
CODE, J, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SHARD = next((tuple(map(int, a[8:].split("/"))) for a in sys.argv if a.startswith("--shard=")), (0, 1)); REST = [a for a in sys.argv[4:] if a != "--all" and not a.startswith("--shard=")]; ALL = "--all" in sys.argv; ONLY = set(REST)
P, H, A, E, G, R, U, K, I = "app/dnsproxy.py", "app/dohttp.py", "app/dnsaddr.py", "app/engine/dns.py", "app/nftgen.py", "app/engine/routes.py", "app/users.py", "app/checks.py", "app/engine/__init__.py"
M = [
 ("КОНТРОЛЬ", P, "HEDGE_AFTER = 1.5\n", "HEDGE_AFTER = 1.50\n"),
 # --- разбор и ответы самой программы
 ("canary", P, 'if q["name"] == CANARY:', 'if False:'),
 ("aaaa", P, 'if q["qtype"] == T_AAAA and q["qclass"] == 1:', 'if False:'),
 ("https-rule", P, 'if dom and q["qtype"] in (T_HTTPS, T_SVCB) and q["qclass"] == 1:', 'if False:'),
 ("https-svcb", P, 'if dom and q["qtype"] in (T_HTTPS, T_SVCB)', 'if dom and q["qtype"] in (T_HTTPS,)'),
 ("https-everyone", P, 'if dom and q["qtype"] in (T_HTTPS, T_SVCB)', 'if q["qtype"] in (T_HTTPS, T_SVCB)'),
 ("label-dot", P, '        if b"." in label:', '        if False:'),
 ("name-255", P, "        if off - start > 255:", "        if False:"),
 ("neg-soa-min", P, 'neg = min(ttl, struct.unpack("!I", msg[p:p + 4])[0])', "neg = ttl"),
 ("neg-max", P, "return min(NEG_TTL_MAX, neg if neg is not None else NEG_TTL_DEFAULT), offs", "return (neg if neg is not None else NEG_TTL_DEFAULT), offs"),
 ("servfail-cached", P, "        return 0, offs                               # SERVFAIL и прочее не храним", "        return 60, offs"),
 ("ttl-max", P, "return min(min(ttls), TTL_MAX), offs", "return min(ttls), offs"),
 ("ttl-minus", P, "return _for_client(with_ttl(hit[2], hit[3], int(now - hit[1])), query, q)", "return _for_client(hit[2], query, q)"),
 ("for-client-question", P, "        reply = reply[:12] + query[12:q[\"qend\"]] + reply[q[\"qend\"]:]\n", "        pass\n"),
 ("truncated", P, "        if len(reply) > q[\"udp_max\"]:", "        if False:"),
 ("udp-max-cap", P, "max(512, min(rclass, 4096))", "max(512, rclass)"),
 # --- кому и каким путём
 ("not-client", P, "        if not self.proxy.allowed(addr[0]):\n            return", "        if False:\n            return"),
 ("not-client-tcp", P, "            if not self.allowed(ip) or tcp[ip] > CLIENT_TCP_MAX:", "            if tcp[ip] > CLIENT_TCP_MAX:"),
 ("tcp-max", P, "            if not self.allowed(ip) or tcp[ip] > CLIENT_TCP_MAX:", "            if not self.allowed(ip):"),
 ("net-route", P, "        n = proto_of_net(self.cfg, ip)\n        return n[\"route\"] if n else self.cfg.get(\"default\")", "        return self.cfg.get(\"default\")"),
 ("net-policy", P, "pol = (proto_of_net(getattr(self, \"cfg\", None) or {}, ip) or {}).get(\"policy\", \"p_global\")", "pol = \"p_global\""),
 ("rule-first", P, "        for rule in (self.dom.get(\"policies\") or {}).get(pol) or ():", "        for rule in reversed((self.dom.get(\"policies\") or {}).get(pol) or ()):"),
 ("block-own-dns", P, "own = () if not rule[1] else tuple(", "own = () if rule[1] is False else tuple("),
 ("own-self", P, "tuple(s for s in rule[2] or () if s not in self.self_addrs)", "tuple(rule[2] or ())"),
 ("shared-self", P, "        if srv(server)[1] in self.self_addrs:", "        if False:"),
 ("held-refused", P, "        route = dom[0] if dom and dom[0] is not None else self.route(ip)", "        route = dom[0] if dom and dom[0] else self.route(ip)"),
 ("legs", P, "legs = None if servers else legs_of(route)", "legs = None"),
 ("legs-tcp", P, "out.append((s, int(m or 0), bool(t)))", "out.append((s, int(m or 0), False))"),
 ("mark-socket", P, "            s.setsockopt(socket.SOL_SOCKET, SO_MARK, mark)", "            pass"),
 ("socks-tcp", P, "            elif tcp:                                            #", "            elif False:                                            #"),
 ("key-path", P, 'key = (mark if legs is None else legs, servers, q["name"]', 'key = (0, servers, q["name"]'),
 ("key-own", P, 'key = (mark if legs is None else legs, servers, q["name"]', 'key = (mark if legs is None else legs, (), q["name"]'),
 ("key-flags", P, 'q["qtype"], q["qclass"], flags)', 'q["qtype"], q["qclass"], 0)'),
 ("key-legs", P, 'key = (mark if legs is None else legs, servers', 'key = (mark, servers'),
 ("wkey-tcp", P, "        wkey = key + (tcp,)", "        wkey = key"),
 # --- шифрование
 ("never-plain-named", P, '        if own or "://" in server:\n            return srv(server)[0]', '        if own:\n            return srv(server)[0]'),
 ("own-digits-plain", P, '        if own or "://" in server:\n            return srv(server)[0]', '        if "://" in server:\n            return srv(server)[0]'),
 ("cert-check", P, "    ctx = ssl.create_default_context(cafile=cafile)\n", "    ctx = ssl.create_default_context(cafile=cafile); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE\n"),
 ("cert-check-doh", P, "    ctx_doh = ssl.create_default_context(cafile=cafile)\n", "    ctx_doh = ssl.create_default_context(cafile=cafile); ctx_doh.check_hostname = False; ctx_doh.verify_mode = ssl.CERT_NONE\n"),
 ("tls12", P, "    ctx.minimum_version = ssl.TLSVersion.TLSv1_2\n", ""),
 ("answer-id", P, "        if not reply or len(reply) < 12 or struct.unpack(\"!H\", reply[:2])[0] != qid \\\n", "        if not reply or len(reply) < 12 \\\n"),
 ("answer-question", P, "                or reply[12:q[\"qend\"]].lower() != query[12:q[\"qend\"]].lower():", "                or False:"),
 ("random-id", P, "        qid = secrets.randbelow(65536)       #", "        qid = 1       #"),
 ("no-address", P, "            if not addr:\n                self._fail(server, \"no address\")", "            if False:\n                self._fail(server, \"no address\")"),
 ("find-plain-named", P, 'digits = tuple(s for s in cfg.get("upstreams") or () if "://" not in s)', 'digits = tuple(cfg.get("upstreams") or ())'),
 ("name-ttl", P, "ip, ttl = got[0][0], max(NAME_TTL_MIN, min(int(got[0][1]), NAME_TTL_MAX))", "ip, ttl = got[0][0], 10 ** 9"),
 ("name-keep", P, "            ip = hit[0]                         #", "            ip = None                         #"),
 ("doh-status", P, '    if status[1] != "200":', '    if False:'),
 ("doh-big", P, '        if int(headers["content-length"]) > DOH_BODY_MAX:', '        if False:'),
 ("nodelay", P, "            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)", "            pass"),
 ("tc-tcp", P, "                if struct.unpack(\"!H\", reply[2:4])[0] & 0x0200 and not checking:", "                if False:"),
 # --- очередь, молчащие, отказ
 ("hurry", P, "            return await asyncio.wait_for(fut, QUEUE_WAIT if hurry else TURN_WAIT)", "            return await asyncio.wait_for(fut, TURN_WAIT)"),
 ("busy-last", P, "                asks.append((server, m, t))\n", ""),
 ("servfail-next", P, "                servfail = reply\n                continue ", "                return reply\n                continue "),
 ("refuse-next", P, "                refused = reply\n                continue", "                return reply"),
 ("refuse-fresh", P, "        if _CHECKING.get() or time.monotonic() - self.__dict__.setdefault(\"served\", {}).get(key, -1e9) < REFUSE_FRESH:", "        if _CHECKING.get():"),
 ("silent-last", P, "            order.sort(key=lambda e: bool((x := sts.get((own, e, mark))) and x.last))", "            pass"),
 ("silent-check-first", P, "            got = await self._server_check(key, tcp)\n            if got is not None and st.refuses", "            got = None\n            if got is not None and st.refuses"),
 ("silent-back", P, "            st.last = False\n            self.stats[\"srv_back\"]", "            self.stats[\"srv_back\"]"),
 ("silent-recheck", P, "        self._recheck(asks, servers)\n", ""),
 ("early-check", P, "            early = asyncio.get_running_loop().call_later(CHECK_EARLY, self._server_failed, key, tcp)", "            pass"),
 ("client-share", P, "        if held < self.each:\n            return self.free > (self.kept if slow else 0)", "        if True:\n            return self.free > 0"),
 ("client-full", P, "        if len(mine) >= PER_CLIENT + PER_CLIENT_WAIT and", "        if False and"),
 ("inflight-max", P, "        if n >= MAX_INFLIGHT:\n            return \"inflight_full\"", "        if False:\n            return \"inflight_full\""),
 ("join-max", P, "            if rec.waiting >= JOIN_MAX or self.__dict__.get(\"followers\", 0) >= JOIN_ALL:", "            if False:"),
 ("cache-bytes", P, "or self.cache_bytes + len(reply) > CACHE_BYTES):", "):"),
 ("hedge", P, "            if time.monotonic() - rec.started >= HEDGE_AFTER:", "            if False:"),
 ("hedge-max", P, "        if hedging.get(hk, 0) >= HEDGE_MAX:", "        if False:"),
 ("hedge-live", P, "        return p is not None and not _busy(p.probe)", "        return p is not None"),
 ("path-check", P, "            self._seen(p, ok or p.ok_at >= started)", "            self._seen(p, False)"),
 ("pool-retry", P, "            if fresh or not isinstance(e, Exception):\n                raise", "            raise"),
 ("pool-idle", P, "if c.reusable and time.monotonic() - c.used < POOL_IDLE and not c.reader.at_eof():", "if c.reusable and not c.reader.at_eof():"),
 ("pool-eof", P, "if c.reusable and time.monotonic() - c.used < POOL_IDLE and not c.reader.at_eof():", "if c.reusable and time.monotonic() - c.used < POOL_IDLE:"),
 # --- перечитывание
 ("fresh-udp", P, "    def datagram_received(self, data, addr):\n        self.proxy.fresh()\n", "    def datagram_received(self, data, addr):\n"),
 ("fresh-tcp", P, "                self.fresh()\n                reply = await self.resolve(query, q, ip)", "                reply = await self.resolve(query, q, ip)"),
 ("light", P, "        light = old != cfg and listen_only(old, cfg)", "        light = False"),
 ("light-by-name", P, "            return [(r, [files.get(lid) for lid in r[0]]) for r in pols.get(name) or ()]", "            return name"),
 ("moved-exits", P, "        moved = _moved_exits(old, cfg)\n", "        moved = set()\n"),
 ("new-servers-cache", P, "            self.cache.clear()                       #", "            pass                       #"),
 ("asking-reset", P, "        self.asking = {}\n        # молчащие", "        # молчащие"),
 ("lists-reread", P, "lists[lid] = hit[1] if hit and hit[0] == sig else", "lists[lid] = hit[1] if hit else"),
 ("early-hup", P, '    if globals().get("_EARLY_HUP"):\n        proxy.stale = True', '    if False:\n        proxy.stale = True'),
 ("listen-both", P, "                    for x in (us, ts, udp):\n                        if x is not None:\n                            x.close()", "                    for x in (us, ts):\n                        if x is not None:\n                            x.close()"),
 ("listen-retry", P, "            if errs and not self.__dict__.get(\"_listen_retry\"):", "            if False:"),
 ("listen-none", P, "    if not proxy.listeners:\n", "    if False:\n"),
 ("freebind", P, "        s.setsockopt(socket.SOL_IP, IP_FREEBIND, 1)\n", ""),
 ("rcvbuf", P, "            _room(s, UDP_RCVBUF)", "            pass"),
 ("beat", P, "                    os.utime(p)\n", "                    pass\n"),
 ("times-plan", P, "        self.times = {k: v for k, v in self.__dict__.get(\"times\", {}).items() if any(k[1] == m for m, _ in self.ways.get(k[0]) or ())}\n", ""),
 # --- dohttp
 ("h2-status", H, "    if status is not None and status != 200:\n        raise DohError(f\"DoH: HTTP {status}\")\n    return body\n\n\n# ---", "    return body\n\n\n# ---"),
 ("h2-ctl", H, "            if ctl > H2_CTL_MAX or (typ == 6 and n != 8):", "            if False:"),
 ("h2-goaway", H, "            conn.reusable = False\n            last =", "            last ="),
 ("h2-body", H, "            if len(body) > 70000:\n                raise DohError(\"HTTP/2", "            if False:\n                raise DohError(\"HTTP/2"),
 ("h2-window", H, "                w.write(h2_frame(8, 0, 0, struct.pack(\"!I\", n)))", "                pass"),
 ("h3-verify", H, "            lib.SSL_CTX_set_verify(self.ctx, SSL_VERIFY_PEER, None)", "            lib.SSL_CTX_set_verify(self.ctx, 0, None)"),
 ("h3-host", H, "            if not lib.SSL_set1_host(self.ssl, sni):", "            if False:"),
 ("h3-closed", H, "                    if self.closed or conn.queries >= H3_CONN_QUERIES:", "                    if conn.queries >= H3_CONN_QUERIES:"),
 # --- запись
 ("addr-v6", A, "        raise DnsAddrError(\"v6\", s)\n    if a.is_unspecified", "        return None\n    if a.is_unspecified"),
 ("addr-at-host", A, "    if ip and _ipv4_quiet(name):", "    if False:"),
 ("addr-h3-shared", A, "        if shared and p[\"mode\"] == \"doh3\":", "        if False:"),
 ("addr-loopback", A, "    return not (a.is_unspecified or a.is_loopback or a.is_multicast)", "    return True"),
 ("addr-keep", A, "            ips = [a for a in (keep or {}).get(h) or () if a in got]", "            ips = []"),
 ("addr-deadline", A, "        th.join(max(0.0, end - time.monotonic()))", "        th.join()"),
 ("disk-digits", A, "            s[SHARED] = [e for e in d if is_plain(e)]       #", "            s[SHARED] = d       #"),
 ("disk-edited", A, "            [e for e in whole if is_plain(e)] == list(plain or [])", "            True"),
 # --- движок
 ("e-block-temp", E, "                return legs or [(entry, None, eff)]", "                continue"),
 ("e-block-literal", E, 'if hit is None or (hit.get("outbound") == "block" and not hit.get("balance")):', "if hit is None:"),
 ("e-block-domrule", E, 'if not any(lid in dl for lid in r["lists"]) and any(self.matcher', 'if any(self.matcher'),
 ("e-block-local", E, "            if any(a in n for n in local):", "            if False:"),
 ("e-block-cloud", E, "            if a in link or ip in nftgen.CLOUD_ADDRS:", "            if False:"),
 ("e-allows-nothing", E, "        if _allows_nothing(pol):", "        if False:"),
 ("e-not-running", E, "if isinstance(eff, int) and (eff in running or config.DRY_RUN):", "if isinstance(eff, int):"),
 ("e-tcp", E, '"tcp": kinds.get(eff) == "socks5"}', '"tcp": False}'),
 ("e-temp-block", E, '        if pol["default"] != "block" or pol.get("balanced"):\n            return None, "block"', '        if pol["default"] != "block":\n            return None, "block"'),
 ("e-split-path", E, "        split |= {k for k in own if self.dns_path(", "        split |= {k for k in () if self.dns_path("),
 ("e-way-held", E, 'return (route(eff) if eff != "block" else None) or False', 'return route(eff) if eff != "block" else None'),
 ("e-none-rule", E, "                    rules.append([list(lids), way(o)])", "                    if way(o) is not None: rules.append([list(lids), way(o)])"),
 ("e-exit-name", E, "return self._addressed(entries) if direct else [dnsaddr.for_proxy(e, {}) for e in entries]", "return self._addressed(entries)"),
 ("e-spare", E, "            if dnsaddr.names([e]) and dnsaddr.host(e) in spare and", "            if False and"),
 ("e-disk-names", E, "            self._names_keep({n: hit[0]", "            ({n: hit[0]"),
 ("e-names-spent", E, "            if not fresh:\n                spent[1] += time.monotonic() - now", "            pass"),
 ("e-exits-hash", E, '"exits": {str(nftgen.mark_for(u["num"])): _sha(str(u.get("config") or "")) for u in st["upstreams"]},', '"exits": {},'),
 ("e-self", E, '"self": self.dns_selfs(t, plan)}', '"self": []}'),
 ("e-selfs-off", E, "            for p in protos.CONFIGS:            # у входа SOCKS5 адреса сервера в VPN нет", "            for p in ():            # у входа SOCKS5 адреса сервера в VPN нет"),
 ("e-key-target", E, "        key = t.key\n        d = self.dns\n", "        key = (t.key, tuple(cfg[\"listen\"]))\n        d = self.dns\n"),
 ("e-hung", E, "        if d and (d.key != key or d.proc.poll() is not None or self._dns_hung()):", "        if d and (d.key != key or d.proc.poll() is not None):"),
 ("e-lived", E, "        if now - d.started >= DNS_LIVED:\n            self._dns_retry = 0.0", "        pass"),
 ("e-pause", E, "            wait = DNS_PAUSE - (clock() - self._dns_retry) if self._dns_retry else 0", "            wait = 0"),
 ("e-beat-unlink", E, "                os.unlink(DNS_BEAT)", "                pass"),
 ("e-off-retry", E, "            self._dns_retry = 0.0\n            return\n        if not isinstance", "            return\n        if not isinstance"),
 ("e-said-once", E, "                    self._dns_said = True\n", ""),
 ("e-port-words", E, "                    tail = Msg(\"srv.port_busy\", port=DNS_PORT)", "                    pass"),
 ("e-hup", E, "            d.proc.send_signal(signal.SIGHUP)", "            pass"),
 ("e-gate-shut", E, "        want = set() if shut else", "        want ="),
 ("e-gate-holds", E, "        on = () if shut else self._dns_holds()\n        while", "        on = tuple(sorted(want))\n        while"),
 ("e-gate-tcp", E, "        return tuple(sorted(got[0] & got[1]))", "        return tuple(sorted(got[0]))"),
 ("e-stats-pid", E, '                if s.get("pid") == d.proc.pid:', "                if True:"),
 ("e-last-show", E, "            if p is None or now - since < DNS_LAST_SHOW or", "            if p is None or"),
 ("r-dns-none", R, "        return out or None\n\n    def dns_redirect", "        return {k: v for k, v in out.items() if v} or None\n\n    def dns_redirect"),
 ("r-late-flush", I, "                self._dns_gate(t, st)           #", "                pass           #"),
 ("g-dns-any", G, "    dns_of = {n: dns_to.get(n) or known[0] for n in names}", "    dns_of = {n: dns_to[n] for n in names if dns_to.get(n)}"),
 ("g-853-tcp", G, "        *((f'\\t\\tiifname {ifm(dns_ifs)} tcp dport 853 reject with tcp reset',\n           f'\\t\\tiifname {ifm(dns_ifs)} udp dport 853 reject') if dns_ifs else ()),", "        *((f'\\t\\tiifname {ifm(dns_ifs)} udp dport 853 reject',) if dns_ifs else ()),"),
 ("g-853-udp", G, "           f'\\t\\tiifname {ifm(dns_ifs)} udp dport 853 reject') if dns_ifs else ()),", "           ) if dns_ifs else ()),"),
 ("g-53-closed", G, '                       f"\\t\\tiifname {w} udp dport 53 reject\\n\\t\\tiifname {w} tcp dport 53 reject with tcp reset\\n\\t}}")', '                       "\\t}")'),
 ("u-profile-one", U, "    return [addr, addr] if addr else dns_ips(s)", "    return [addr] if addr else dns_ips(s)"),
 ("u-profile-second", U, "    return [addr, addr] if addr else dns_ips(s)", "    return [addr, dns_ips(s)[0]] if addr else dns_ips(s)"),
 ("u-need-ip", U, '        raise UserError(Msg("srv.dns_need_ip"))', "        pass"),
 ("u-name-lost", U, "        if lost:\n            raise UserError", "        if False:\n            raise UserError"),
 ("u-self", U, "            if hit:\n                raise UserError(Msg(\"err.rule_dns_self\"", "            if False:\n                raise UserError(Msg(\"err.rule_dns_self\""),
 ("k-self", K, "                if hit:\n                    bad(Msg(\"err.rule_dns_self\"", "                if False:\n                    bad(Msg(\"err.rule_dns_self\""),
 ("k-name", K, "            if n not in got:\n                bad(Msg(\"err.dns_name\"", "            if False:\n                bad(Msg(\"err.dns_name\""),
 ("k-h3", K, "    if look and any(map(dnsaddr.is_h3, entries)) and not dohttp.h3_supported():", "    if False:"),
]
FIRST = "p2e p2c p2 p2b dns dnsaddr yu2 yu3 ch6 s32k p2d p2g away away2 s31b router socks9 v125_p31 v125_p31d v125_p31e v125_p31zh v125 v125_z doh_http v121 v121c v121i v1122 v122 v126_l v126_t v126_u v119 v115 v114 rules ch1 ch2 ch4 sh1 sh3 p4b ui texts v127_p5 v120 v120b v123 v124".split()
files = []
for t in FIRST:
    for f in (f"tests/test_v127_{t}.py", f"tests/test_{t}.py"):
        if os.path.exists(f"{CODE}/{f}") and f not in files: files.append(f)
if ALL:                 # сперва вероятные, потом все остальные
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
        r = subprocess.run([sys.executable, "-m", "py_compile", f"{c}/{f}"] if f.endswith(".py") else ["bash", "-n", f"{c}/{f}"], capture_output=True, text=True)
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

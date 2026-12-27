"""Держит ли тест: по одной поломке на защиту части 2а (посредник, HTTP/3 по имени). python3 -I mut2a.py <код> <потоков> <файл итога> [--all] [--shard=i/n] [имена]"""
import collections, concurrent.futures as cf, os, shutil, subprocess, sys, tempfile
CODE, J, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SHARD = next((tuple(map(int, a[8:].split("/"))) for a in sys.argv if a.startswith("--shard=")), (0, 1)); REST = [a for a in sys.argv[4:] if a != "--all" and not a.startswith("--shard=")]; ALL = "--all" in sys.argv; ONLY = set(REST)
P, Q, K, E, G, R = "app/sniproxy.py", "app/quic.py", "app/nfqueue.py", "app/engine/sni.py", "app/nftgen.py", "app/engine/routes.py"
M = [
 ("КОНТРОЛЬ", P, 'QUIC_HOLD = 0.1 ', 'QUIC_HOLD = 0.10 '),
 # --- имя
 ("tls-records", P, "            raise Fragmented(f\"{n} records\")", "            return None"),
 ("tls-fragmented-closed", P, "            return data, False  # как недочитанное: закрыть", "            return data, None  # как недочитанное: закрыть"),
 ("tls-empty-record", P, "        if rlen == 0:", "        if False:"),
 ("tls-partial", P, "    if name is False and data:", "    if False:"),
 ("client-partial-closed", P, "            if name is False:\n                # не дошёл", "            if False:\n                # не дошёл"),
 ("sni-lower", P, '.decode("ascii", "replace").lower().rstrip(".")', '.decode("ascii", "replace")'),
 ("host-port", P, '(v.rsplit(":", 1)[0] if ":" in v else v).rstrip(".")', 'v.rstrip(".")'),
 ("host-case", P, 'if k.strip().lower() == "host":', 'if k.strip() == "Host":'),
 ("host-big-head", P, "        return _host_line(lines) or False", "        return _host_line(lines)"),
 ("http-ge", P, "    if len(data) < 4 and any(m.startswith(data) for m in HTTP_METHODS):", "    if False:"),
 ("match-long", P, "    if len(name) > 253: ", "    if False: "),
 ("match-suffix", P, 'return any(".".join(labels[i:]) in doms for i in range(len(labels)))', "return name in doms"),
 # --- решение
 ("no-policy-block", P, '            return {"block": True}, None, None', '            return {"mark": 0}, None, None'),
 ("cloud", P, "            if any(ipaddress.ip_address(dip) in n for n in CLOUD_NETS):", "            if False:"),
 ("self-loop", P, "            if (dip, dport) == sock.getsockname()[:2]:", "            if False:"),
 ("not-client", P, "            if not _in_nets(peer, self.net):\n                return", "            if False:\n                return"),
 ("own-direct", P, "            own = dip in own_addrs()", "            own = False"),
 ("own-block", P, 'if own and (to.get("exit") or to.get("mark")):', "if own:"),
 ("net-policy", P, 'pname = next((n for net, n in (self.cfg.get("net_policy") or {}).items() if _in_nets(client, (_net(net),))), "p_global")', 'pname = "p_global"'),
 ("lim-foreign", P, "return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 and not v & ~0x00FF0000 else 0", "return v if isinstance(v, int) else 0"),
 ("lim-client-side", P, "                sock.setsockopt(socket.SOL_SOCKET, SO_MARK, with_lim(0, lim))", "                pass"),
 ("lim-site-side", P, 'with_lim(int(to.get("mark") or 0), lim))', 'int(to.get("mark") or 0))'),
 ("live-while-opening", P, "            live = Live(peer, name, dip, via, asyncio.current_task().cancel)\n            self.live.add(live)", "            live = Live(peer, name, dip, via, asyncio.current_task().cancel)"),
 ("no-program-refuse", P, '                    raise OSError("SOCKS5 exits: no program")', '                    pass'),
 ("join-only-ours", P, 'via in ((self.cfg.get("sox") or {}).get("exits") or ()) and await', 'via != "direct" and await'),
 # --- пересылка
 ("relay-reset", P, "            cut = not await relay.run()", "            await relay.run(); cut = False"),
 ("relay-idle", P, "                if time.monotonic() - self.at > IDLE_TIMEOUT:", "                if False:"),
 ("relay-dead-unread", P, "                if dead is not None:", "                if False:"),
 ("relay-rest", P, "                    return await self.rest(e.side, tasks)", "                    return False"),
 ("relay-rst-wait", P, "            elif time.monotonic() - since >= RST_WAIT:", "            elif False:"),
 ("relay-nap", P, "                        if (pause := tcpmem.nap(miss)) is None:", "                        if (pause := None) is None:"),
 ("send-first-timeout", P, "await asyncio.wait_for(asyncio.get_running_loop().sock_sendall(sock, data), CONNECT_TIMEOUT)", "await asyncio.get_running_loop().sock_sendall(sock, data)"),
 ("connect-timeout", P, "await asyncio.wait_for(loop.sock_connect(s, (ip, port)), CONNECT_TIMEOUT)", "await loop.sock_connect(s, (ip, port))"),
 ("tune-keepalive", P, "(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),", "(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 0),"),
 ("listener-linger", P, "            listener.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)", "            pass"),
 ("stop-all", P, "    while not all(t.done() for t in tasks):", "    while False:"),
 # --- программа выходов
 ("hand-max", P, "if len(self.out) >= HAND_MAX or not self.open():", "if not self.open():"),
 ("hand-dead-active", P, "        for i in list(self.live):\n            self.ended(i)", "        pass"),
 ("join-cancel-cut", P, "            self.live.pop(i, None)\n            self.put({\"cut\": [i]})\n            raise", "            self.live.pop(i, None)\n            raise"),
 # --- смена пути
 ("drop-gen", P, 'if self.drop_gen is None or d["gen"] > self.drop_gen:', "if True:"),
 ("drop-qdone", P, "        self.qdone = {k: v for k, v in self.qdone.items()\n                      if not exits", "        self.qdone = {k: v for k, v in self.qdone.items()\n                      if True or not exits"),
 ("drop-exits", P, "            if x.out not in exits and (not c or", "            if (not c or"),
 ("relist", P, "        self.relist(old)", "        pass"),
 ("relist-qdone", P, "        self.qdone = {}                     #", "        pass                     #"),
 ("relist-new-list", P, "tuple({**b, **{k: v for k, v in a.items() if k in b}} for a, b in zip(old, new))", "tuple(a for a, b in zip(old, new))"),
 ("hup-lost", P, "        while self.hup_pending:\n            self.hup_pending = False", "        if self.hup_pending:\n            self.hup_pending = False"),
 ("early-hup", P, "        if EARLY_HUP:\n", "        if False:\n"),
 ("bad-reload-keeps", P, '                log(f"reload: {e}")             # прежние настройки остаются\n                continue', '                raise'),
 # --- QUIC
 ("q-timeout-block", P, "            self.quic_finish(key, block)\n\n    def remember", "            self.quic_finish(key, 0xE100)\n\n    def remember"),
 ("q-notinitial-block", P, '            self._quic_count("quic_unknown")\n            self.queue.verdict(pid, True, block)', '            self._quic_count("quic_unknown")\n            self.queue.verdict(pid, True, passm)'),
 ("q-bad-block", P, '            self._quic_count("quic_bad")\n            self.queue.verdict(pid, True, block)\n            return', '            self._quic_count("quic_bad")\n            self.queue.verdict(pid, True, passm)\n            return'),
 ("q-busy", P, "            if len(self.qflows) >= QUIC_FLOWS_MAX:", "            if False:"),
 ("q-error-block", P, "                self.queue.verdict(pid, True, block)\n\n    def on_packet", "                self.queue.verdict(pid, True, passm)\n\n    def on_packet"),
 ("q-no-policy", P, '            return int(q.get("block") or 0)\n        rule, _', '            return int(q.get("pass") or 0)\n        rule, _'),
 ("q-remember", P, "        self.remember(key[:4], mark)", "        pass"),
 ("q-remember-ttl", P, "        if done and done[1] > time.monotonic():", "        if done:"),
 ("q-remember-max", P, "        if len(self.qdone) >= QUIC_DONE_MAX:", "        if False:"),
 ("q-other-remember", P, "            self.remember(five, passm)\n", ""),
 ("q-qmark-block", P, 'return int(rule.get("qmark") or q.get("block") or 0)', 'return int(rule.get("qmark") or q.get("pass") or 0)'),
 ("quic-0rtt", Q, 'return "initial" if (datagram[0] >> 4) & 3 == INITIAL_TYPE[version] else "quic"', 'return "initial" if (datagram[0] >> 4) & 3 == INITIAL_TYPE[version] else "other"'),
 ("quic-other-version", Q, '    return "quic"                            # короткий', '    return "other"                            # короткий'),
 ("quic-v2", Q, "INITIAL_TYPE = {V1: 0, V2: 1}", "INITIAL_TYPE = {V1: 0, V2: 0}"),
 ("quic-parts-max", Q, "            if off not in self.parts and len(self.parts) >= PARTS_MAX:", "            if False:"),
 ("quic-hello-max", Q, "            if off + len(data) > HELLO_MAX or not data:", "            if not data:"),
 ("quic-overlap", Q, "            if off + len(data) > pos:\n                buf += data[pos - off:]", "            if off == pos:\n                buf += data"),
 ("quic-not-hello", Q, '            raise NotInitial("not client hello")', "            return None"),
 ("quic-keys-max", Q, "    if len(_keys) >= KEYS_MAX:", "    if False:"),
 ("quic-second-packet", Q, "        crypto += _decrypt(b[:end], version, cid, q)\n        p += end", "        crypto += _decrypt(b[:end], version, cid, q)\n        break"),
 ("nfq-failopen", K, "                pass                                    # старое ядро без флагов — без FAIL_OPEN", "                raise"),
 ("nfq-fragment", K, "    if struct.unpack(\"!H\", packet[6:8])[0] & 0x3FFF:", "    if False:"),
 ("nfq-ihl", K, "    ihl = (packet[0] & 0x0F) * 4", "    ihl = 20"),
 ("nfq-full-send", K, "        except BlockingIOError:\n            self.sock.setblocking(True) ", "        except BlockingIOError:\n            return\n            self.sock.setblocking(True) "),
 # --- движок
 ("e-qmark-noquic", E, 'if u and (self.parsed(u).kind != "socks5" or u.get("quic")):', "if u:"),
 ("e-qmark-default-block", E, "        return config.MARK_BLOCK\n\n    # ----", "        return config.QUIC_PASS_MARK\n\n    # ----"),
 ("e-watch-hung", E, "                if not d or d.proc.poll() is None and not hung():", "                if not d or d.proc.poll() is None:"),
 ("e-nostart-block", E, "                self._sni_no_start = self._sni_wait = True      # не запустился", "                pass      # не запустился"),
 ("e-noaddr-block", E, "            self._sni_wait = True\n            self._sni_retry = 0.0 ", "            self._sni_retry = 0.0 "),
 ("e-pause-nostart", E, '                if getattr(self, "_sni_no_start", False):\n                    self._sni_wait = True', '                if False:\n                    self._sni_wait = True'),
 ("e-lived", E, "if not self._sni_no_start and clock() - d.started >= SNI_LIVED:", "if False:"),
 ("e-stop-retry", E, "            self._sni_retry = 0.0           # остановили сами: правила", "            pass           # остановили сами: правила"),
 ("e-beat-unlink", E, "                os.unlink(SNI_BEAT)", "                pass"),
 ("e-event-once", E, "                if not getattr(self, \"_sni_said\", False): ", "                if True: "),
 ("e-lim-key", E, 'rlim = lab and getattr(self, "_rlim_key", None) == t.key', "rlim = lab"),
 ("e-qlab-key", E, 'qlab = lab and getattr(self, "_qlab_key", None) == t.key', "qlab = lab"),
 ("e-drops-keep", E, 'sent = [d for d in sent if self.sni and not (isinstance(done, int) and d["gen"] <= done)]', "sent = []"),
 ("e-names", E, '        if memo.get(lid, (None,))[0] != m:', "        if lid not in memo:"),
 ("e-mtime", E, "h = _sha(json.dumps([cfg, mt], sort_keys=True))", "h = _sha(json.dumps([cfg], sort_keys=True))"),
 ("e-stats-pid", E, 'return s if s.get("pid") == self.sni.proc.pid else {}', "return s"),
 ("e-input-del", E, 'cmds.append(f"while iptables -C {rule} 2>/dev/null; do iptables -D {rule}; done")', "pass"),
 ("e-input-follow", E, '        if self.sni is not None:\n            self._input_rule(t, "add")', '        if False:\n            self._input_rule(t, "add")'),
 ("e-conf-0600", E, 'os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)\n            with os.fdopen(fd, "w") as f:\n                json.dump(cfg, f)', 'os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)\n            with os.fdopen(fd, "w") as f:\n                json.dump(cfg, f)'),
 ("r-quic-ready", R, 'return config.DRY_RUN or (self.sni_stats().get("quic") == "on")', "return True"),
 ("r-useless-ip", R, "                    all((int(o) if isinstance(o, int) else o) == plain for _, o in ip_rules):", "                    True:"),
 ("r-useless-keep", R, "            if dom and not keep and not held and", "            if dom and not held and"),
 # --- набор правил
 ("g-quic-clear", G, "{closed}\\t\\tmeta mark set 0x0\n", "{closed}"),
 ("g-quic-live", G, "live = sorted({mark_for(n) for n in up_nums} |", "live = sorted({mark_for(n) for n in range(1, 40)} |"),
 ("g-sniff-forward", G, "        f'\\t\\tiifname {w} meta mark {config.SNIFF_MARK:#x} reject with icmp type admin-prohibited',\n", ""),
 ("g-sniff-new", G, "ct state new meta mark set {config.SNIFF_MARK:#x} accept", "meta mark set {config.SNIFF_MARK:#x} accept"),
 ("g-sniff-dnat", G, '        lines.append("\\t\\ttcp dport { 80, 443 } ct status dnat accept")\n', ""),
 ("g-webblock-quic", G, "        lines.append(f\"\\t\\tudp dport 443 goto {oc('block')}\")\n    if sniff:", "    if sniff:"),
 ("g-mss-out", G, "        if mss:\n            out.append(\"\\tchain c_mss_out", "        if False:\n            out.append(\"\\tchain c_mss_out"),
 ("g-pin", G, "goto c_pin\n{by_mark}", "accept\n{by_mark}"),
 ("g-guard-policy", G, "f\"\\t\\tmeta mark {config.SNIFF_OUT_BASE:#x}-{config.QUIC_PASS_MARK - 1:#x} drop\\n\"", "\"\""),
 ("g-slots", G, "    busy = set(slots.values())", "    busy = set()"),
]
FIRST = "s31g v126_l2 v120b v125_fix v112 v127_s31b v127_wg v121 v121c v121e v121i v125_p31 v126_l v125_z v124_rules v127_sh3 v127_dnsaddr v126_u v126_t v122 v1122 v119 v125 rules v127_shch2 v127_s32f v121b v121f".split()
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

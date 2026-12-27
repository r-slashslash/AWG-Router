"""Держит ли тест: по одной поломке на защиту части 4а (выходы AmneziaWG, WireGuard, обратные). python3 -I mut4a.py <код> <потоков> <файл итога> [--all] [--shard=k/n] [имена]"""
import collections, concurrent.futures as cf, os, shutil, subprocess, sys, tempfile
CODE, J, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SHARD = next((tuple(map(int, a[8:].split("/"))) for a in sys.argv if a.startswith("--shard=")), (0, 1)); REST = [a for a in sys.argv[4:] if a != "--all" and not a.startswith("--shard=")]; ALL = "--all" in sys.argv; ONLY = set(REST)
T, R, S, V, C, B, X, K, J_ = "app/engine/tunnels.py", "app/engine/roads.py", "app/engine/spare.py", "app/revexit.py", "app/awgconf.py", "app/probe.py", "app/api/exits.py", "app/checks.py", "app/static/js/exits.js"
M = [
 ("КОНТРОЛЬ", T, "HANDSHAKE_POLL = 0.5 ", "HANDSHAKE_POLL = 0.50 "),
 # --- туннели: запуск и остановка
 ("del-before-add", T, '        t.ns(["ip", "link", "del", ifn], check=False)\n        # обратный выход', '        # обратный выход'),
 ("away-del-leftover", T, '                born(["ip", "link", "del", ifn], check=False)       # кусок оборванного переезда', '                pass'),
 ("rev-dns-port", T, "            if port in system.AWG_RESERVED:", "            if False:"),
 ("rev-port-busy", T, 'if not config.DRY_RUN and born(["ss", "-Huan", f"sport = :{port}"]).stdout.strip():', "if False:"),
 ("pre-failed", T, '            if host in getattr(self, "_pre_failed", ()):       # уже ждали его в _prefetch_hosts', "            if False:"),
 ("v6-route-start", T, "            self._v6_route(t, ip)\n            setconf", "            setconf"),
 ("dial-back", T, "            setconf = revexit.dial_back(setconf, self._rev_seen().get(uid))", "            pass"),
 ("fwmark", T, "        setconf = awgconf.with_fwmark(setconf, r.mark)\n", ""),
 ("wg-kernel-forget", T, '                    self._wg_kernel = ("", False)       # модуль с тех пор убрали — следующая попытка спросит ядро заново\n', ""),
 ("net-lost", T, "                if not config.DRY_RUN and self._net_lost(t):", "                if False:"),
 ("kernel-conf-to-go", T, '                    kernel_err, r.engine = msg_of(e), "go"', "                    raise"),
 ("go-kill-nosock", T, "                    r.proc.kill()\n                    try:\n                        r.proc.wait(5)          # не оставлять", "                    try:\n                        r.proc.wait(5)          # не оставлять"),
 ("go-away-pid1", T, "str(1 if away else t.pid)", "str(t.pid)"),
 ("away-mtu", T, '                    born(["ip", "link", "set", ifn, "mtu", str(pc.mtu)])\n', ""),
 ("rp-addr", T, """        t.ns(["ip", "addr", "replace", f"169.254.200.{u['num']}/32", "dev", ifn])\n""", ""),
 ("rp-filter", T, """        t.ns(["sysctl", "-qw", f"net.ipv4.conf.{ifn}.rp_filter=2"], check=False)\n""", ""),
 ("born-away", T, 'return bool(pc.kind == "awg" and pc.listen_port and t.kind == "router")', "return False"),
 ("move-in-del", T, '            born(["ip", "link", "del", ifn], check=False)\n            raise', "            raise"),
 ("wg-probe-leftover", T, '        t.ns(["ip", "link", "del", WG_PROBE_IF], check=False)      # от панели', '        pass      # от панели'),
 ("wg-probe-netlost", T, "            if self._net_lost(t):\n                raise system.SysError(msg_of(e)) from None\n            log.info", "            log.info"),
 ("exit-engine-module", T, 'if forced == "go" or self.kernel_fallback or not self.module_info()["ok"]:', 'if forced == "go" or not self.module_info()["ok"]:'),
 ("engine-follow", T, 'return "kernel" if self.server_engine == "kernel" else "go"', 'return "kernel"'),
 ("engine-off-loaded", T, """            self.server_engine = "kernel" if self.module_info()["loaded"] else "go"\n            self._srv_iface = True""", """            self.server_engine = None\n            self._srv_iface = True"""),
 ("engine-unread", T, "            if seen is not None or self._srv_engine_at[0] != srv.key:", "            if True:"),
 ("engine-newtarget", T, "                self.kernel_fallback = None   # сервер перезапущен", "                pass   # сервер перезапущен"),
 ("engine-pending", T, '                and self.module_info()["ok"])', '                and False)'),
 ("prefetch-pause", T, 'if uid in self.rt or (f and now < f["next"]):', 'if uid in self.rt:'),
 ("setconf-mode", T, "os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)\n        with os.fdopen(fd, \"w\") as f:\n            f.write(setconf)", "os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)\n        with os.fdopen(fd, \"w\") as f:\n            f.write(setconf)"),
 ("setconf-remove", T, "            if not config.DRY_RUN:\n                os.remove(path)", "            pass"),
 ("links-hung", T, "        except subprocess.TimeoutExpired:\n            log.warning(\"ip link show: no answer in 10 s\")\n            return None", "        except subprocess.TimeoutExpired:\n            raise"),
 # --- проход выходов
 ("stop-other-target", T, """if uid not in wanted or wanted[uid]["num"] != r.num or r.target_key != t.key:""", """if uid not in wanted or wanted[uid]["num"] != r.num:"""),
 ("fail-new-sig", T, """            if f and f["sig"] != sig:""", "            if False:"),
 ("fail-forget", T, "            if r and alive and f and now - r.started >= FLAP_SECS:", "            if False:"),
 ("engine-live", T, "and r.engine != how and alive and uid not in waits:", "and r.engine != how and alive:"),
 ("flap", T, "                    if now - r.started < FLAP_SECS:", "                    if False:"),
 ("pause", T, """                if f and now < f["next"]:\n                    continue """, """                if False:\n                    continue """),
 ("waits", T, "                if uid in waits:\n                    self._waiting.add(uid)", "                if False:\n                    self._waiting.add(uid)"),
 ("waits-wg", T, """if wait_engine and pc.kind == "awg" and how != "wg"}""", """if wait_engine and pc.kind == "awg"}"""),
 ("fw-only-up", T, "in self.rt or uid not in self._up_fail)}", ")}"),
 ("fw-dns", T, "if uid in up and p not in system.AWG_RESERVED))", "if uid in up))"),
 ("busy-pause", T, "        if busy and now - since < BUSY_SECS:", "        if False:"),
 ("busy-forever", T, "        if busy and now - since < BUSY_SECS:", "        if busy:"),
 ("failed-once", T, """        elif n == 1 or str(prev.get("err")) != str(err):""", "        else:"),
 # --- живость
 ("each-until", T, """        if time.time() < getattr(self, f"_{tool}_each_until", 0):""", "        if False:"),
 ("dump-hung-each", T, """            setattr(self, f"_{tool}_each_until", time.time() + AWG_ALL_RETRY)\n            return self._dump_each(t, st, tool)""", """            return None"""),
 ("each-busy", T, "            if busy.get(i) is not None and busy[i].is_alive():\n                continue\n", ""),
 ("health-waiting", T, """            if not r and uid in getattr(self, "_waiting", ()):""", "            if False:"),
 ("health-limit", T, "limit = self.parsed(u).rekey_after + 70", "limit = 190"),
 ("beyond-count", T, """>= BEYOND_FAILS\n            healthy""", """>= 1\n            healthy"""),
 ("beyond-off", T, "            healthy = alive and not no_traffic", "            healthy = alive"),
 ("beyond-known", T, """return res["fails"] if res and known else 0""", """return res["fails"] if res else 0"""),
 ("beyond-since", T, """        if res and res.get("since") != r.started:\n            res = None                                    # туннель запущен""", """        if False:\n            res = None                                    # туннель запущен"""),
 ("beyond-trigger", T, "                if known and (n >= BEYOND_FAILS) != (fails >= BEYOND_FAILS):\n                    self.trigger()", "                if False:\n                    self.trigger()"),
 ("beyond-hash", T, "known = self._beyond_seen().get(uid) == chash", "known = uid in self._beyond_seen()"),
 ("connecting-secs", T, "connecting = not healthy and not hs and now - r.started < CONNECTING_SECS", "connecting = False"),
 ("connecting-end", T, "            if now - r.started >= CONNECTING_SECS:\n                return True", "            if False:\n                return True"),
 ("said-worked", T, "        if healthy or worked and not connecting:", "        if healthy or not connecting:"),
 ("said-ok-only", T, """            if u["id"] in self._down_told():""", "            if True:"),
 ("told-deleted", T, """                told &= {u["id"] for u in self.store.snapshot()["upstreams"]}      # удалённые — прочь\n""", ""),
 ("nocall-once", T, "        if silent >= limit and not r.no_call_said:", "        if silent >= limit:"),
 ("nocall-wait", T, "        if silent >= limit and not r.no_call_said:", "        if not r.no_call_said:"),
 ("rev-learn-alive", T, """            if getattr(r, "rev", False) and alive and peer:""", """            if getattr(r, "rev", False) and peer:"""),
 ("rev-seen-mode", T, "os.O_TRUNC, 0o600)        # адреса чужих серверов", "os.O_TRUNC, 0o644)        # адреса чужих серверов"),
 ("rev-seen-gone", T, "        for k in [k for k in seen if k not in ids]:\n            del seen[k]\n        try:\n            tmp = REV_SEEN", "        try:\n            tmp = REV_SEEN"),
 ("reresolve-spare", T, """or uid in self._rr_busy or u.get("spare"):""", """or uid in self._rr_busy:"""),
 ("reresolve-every", T, "        if now - r.reresolved < RERESOLVE_EVERY or", "        if"),
 ("reresolve-v6", T, "                self._v6_route(t, ip)\n                with self.lock:", "                with self.lock:"),
 ("reresolve-same-rt", T, "                    if self.rt.get(uid) is not r:\n                        return\n", ""),
 ("reresolve-hash", T, "                        r.conf_hash = self.up_hash(pc, mark)\n                self.event", "                self.event"),
 ("ports-free-server", T, "(stay.get(uid) != r.port or r.port in servers):", "stay.get(uid) != r.port:"),
 # --- дорога
 ("inside-mark", R, "        if b == srcaddr.SYSTEM or self.exit_inside(u, spare) or self.reverse(u):\n            return 0", "        if b == srcaddr.SYSTEM or self.reverse(u):\n            return 0"),
 ("reverse-mark", R, "        if b == srcaddr.SYSTEM or self.exit_inside(u, spare) or self.reverse(u):\n            return 0", "        if b == srcaddr.SYSTEM or self.exit_inside(u, spare):\n            return 0"),
 ("road-ok-addr", R, "return isinstance(self.direct_out(srcaddr.PFX + b, st), nftgen.Addr)", "return True"),
 ("hash-mark", R, """(f"|{mark:#x}" if mark else "")""", '""'),
 ("hash-mtu", R, " + str(pc.mtu)", ""),
 ("start-road-inside", R, "        if r.mark and srcaddr.private(ip):", "        if False:"),
 ("move-mark", R, """        road = [] if mark == r.mark else ["fwmark", f"{mark:#x}"]""", "        road = []"),
 ("fresh-rev", R, """        if alive or getattr(r, "rev", False):""", "        if alive:"),
 ("fresh-fell", R, "now - (PORT_EVERY if fell else 0)", "now"),
 ("fresh-every", R, "        if now - r.silent < PORT_EVERY:\n            return\n        r.silent = now", "        r.silent = now"),
 ("fresh-once", R, "        if not r.port_said:\n            r.port_said = True", "        if True:\n            r.port_said = True"),
 ("name-every", R, "        if ask and clock() - asked.get(host, -RERESOLVE_EVERY) >= RERESOLVE_EVERY:", "        if ask:"),
 ("name-wake", R, "                if wake and ip != was:", "                if False:"),
 ("roads-keep", R, "        ways = {k: was.get(k) if w == ctflush.KEEP else w for k, w in cur.items()}", "        ways = dict(cur.items())"),
 ("roads-remember", R, "            self._road_was = ways, live         # вернулся", "            pass         # вернулся"),
 ("roads-left", R, "        if not moved and not left:", "        if not moved:"),
 ("roads-retry", R, "        except ValueError:                      # не вышло", "        except ValueError:\n            self._road_was = ways, live                      # не вышло"),
 ("handler-drops", R, "        self._handler_drops(st, left, {uid for uid, _ in moved})", "        pass"),
 # --- запасной адрес
 ("sp-asks", S, "        if self.asked is None or self.asks < ASKS:", "        if self.asked is None:"),
 ("sp-slow", S, "else SILENT if self.known else SLOW", "else SILENT"),
 ("sp-double", S, "                self.wait = min(self.wait * 2, BACK_MAX) if self.trips and now - self.at < HELD else BACK", "                self.wait = BACK"),
 ("sp-trial-double", S, "            self.wait, self.back_at, self.lost = min(self.wait * 2, BACK_MAX), now, now", "            self.back_at, self.lost = now, now"),
 ("sp-late", S, "        late = self.spare and now - self.lost > 2 * TRY", "        late = False"),
 ("sp-told", S, "        if self.told == self.spare:\n            return\n", ""),
 ("sp-emptied", S, """        if road.spare and not u.get("spare"):""", "        if False:"),
 ("sp-changed", S, """        elif road.spare and road.text != u["spare"]:""", "        elif False:"),
 ("sp-roadok", S, "        elif not self.road_ok(st, u, road.spare) and self.road_ok(st, u, there):", "        elif False:"),
 ("sp-flips", S, "            elif road.flips >= FLIPS and road.trial:", "            elif False:"),
 ("sp-samefail", S, "            if spare == r.road.spare:\n                r.road.moved(now, spare, r.road.addr)\n", ""),
 ("sp-hash", S, "            r.conf_hash = self.up_hash(pc, r.mark)      # имя основной", "            pass      # имя основной"),
 ("sp-peer-go", S, """if road.known or r.engine != "go" or""", "if road.known or"),
 ("sp-holds", S, "        self._move_road(t, r, self.parsed(u), road.addr, r.mark)\n        if trying:", "        if trying:"),
 ("sp-pingmatch", S, """who == ip and data[-8:-6] == b"\\0\\0" and data[-4:-2] == b"\\x53\\x70" """, "who == ip "),
 ("sp-blind", S, "            if ok or now - road.tried_at >= BACK_MAX:", "            if ok:"),
 ("sp-others", S, "        if not to or road.asks % 2:", "        if not to:"),
 ("sp-mark", S, "            if mark:\n                s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)\n", ""),
 ("sp-stale-target", S, "if r is not None and r.target_key == t.key and r.iface in counts:", "if r is not None and r.iface in counts:"),
 # --- обратный выход
 ("rev-endpoint", V, """return pc.listen_port if pc.kind == "awg" and not pc.endpoint else 0""", """return pc.listen_port if pc.kind == "awg" else 0"""),
 ("rev-ports-off", V, """if isinstance(u, dict) and u.get("id") != skip and (p := listen_port(u, parsed)):""", """if isinstance(u, dict) and u.get("enabled", True) and u.get("id") != skip and (p := listen_port(u, parsed)):"""),
 ("rev-seen-ok", V, "    if not seen_ok(ep):\n        return setconf\n", ""),
 ("rev-block-disk", V, """                u["fallback"] = "block"\n            # копию""", """                pass\n            # копию"""),
 ("rev-block-bal", V, """            rr["balance_fb"] = "block"\n    out.setdefault""", """            pass\n    out.setdefault"""),
 ("rev-gone", V, """if u.get("id") in up and u.get("fallback") == "block" and not gone(up[u["id"]]):""", """if u.get("id") in up and u.get("fallback") == "block":"""),
 ("rev-circle", V, """            if _circle(st, u["id"]):""", "            if False:"),
 ("rev-leave-fw", V, "    return done + fw_drop()", "    return done"),
 # --- разбор конфига
 ("cf-privkey", C, """    if not KEY_RE.match(ilow.get("privatekey", "")):""", "    if False:"),
 ("cf-pubkey", C, """    if not KEY_RE.match(plow.get("publickey", "")):""", "    if False:"),
 ("cf-strict", C, "if strict else ():", "if False else ():"),
 ("cf-quick", C, "if k.lower() in QUICK_ONLY_KEYS or k.lower() in LOCAL_ONLY_KEYS or v == \"\":", "if k.lower() in LOCAL_ONLY_KEYS or v == \"\":"),
 ("cf-local", C, "if k.lower() in QUICK_ONLY_KEYS or k.lower() in LOCAL_ONLY_KEYS or v == \"\":", "if k.lower() in QUICK_ONLY_KEYS or v == \"\":"),
 ("cf-allowed", C, """            v = "0.0.0.0/0"  # маршруты""", """            pass  # маршруты"""),
 ("cf-keep0", C, """if v.strip("() ").lower() in ("0", "off", ""):""", "if False:"),
 ("cf-keepnone", C, "    if not has_keepalive:", "    if False:"),
 ("cf-rev-allowed", C, """    if listen_port and not plow.get("allowedips"):""", "    if False:"),
 ("cf-rev-port", C, "or not 1 <= int(port) <= 65535:", "or False:"),
 ("cf-mtu", C, "    mtu = max(1100, min(mtu, 1500))\n", ""),
 ("cf-many", C, "    if len(peers) > 1:", "    if False:"),
 ("cf-bomb", C, "    if len(out) > LINK_MAX:", "    if False:"),
 ("cf-recursion", C, "    except RecursionError:              # JSON", "    except ZeroDivisionError:              # JSON"),
 ("cf-plain-params", C, "    if params:\n        return False\n", ""),
 ("cf-plain-keep", C, "        if kl == \"persistentkeepalive\" and v and v.lower() != \"off\"", "        if False"),
 ("cf-fwmark-own", C, """if ln.split("=", 1)[0].strip().lower() != "fwmark"]""", "if True]"),
 ("cf-spare-port", C, "1 <= int(own) <= 65535):", "True):"),
 # --- проверка
 ("pb-mark", B, "        if MARK:\n            s.setsockopt(socket.SOL_SOCKET, SO_MARK, MARK)\n", ""),
 ("pb-ip", B, "    return str(ipaddress.ip_address(s))         # ValueError", "    return s         # ValueError"),
 ("pb-tls", B, "            s = ctx.wrap_socket(s, server_hostname=host)", "            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE; s = ctx.wrap_socket(s, server_hostname=host)"),
 ("pb-beyond", B, """BEYOND = ("1.1.1.1", "8.8.8.8", "77.88.8.8", "223.5.5.5")""", """BEYOND = ("1.1.1.1", "8.8.8.8")"""),
 ("pb-answer", B, """        if not s.recv(1):\n            raise OSError("closed without an answer")\n""", ""),
 # --- API
 ("api-fb-default", X, """body.get("fallback") or "block")""", """body.get("fallback") or "direct")"""),
 ("api-revport-add", X, """    pc = checks.exit_config(body.get("config", ""), strict=True)\n    _reverse_port(pc)\n""", """    pc = checks.exit_config(body.get("config", ""), strict=True)\n"""),
 ("api-revport-edit", X, "        _reverse_port(pc, was)\n", ""),
 ("api-kind", X, "            if old_kind and pc.kind != old_kind:", "            if False:"),
 ("api-rev-clean", X, """            u.pop("spare", None)\n            u.pop("bind", None)\n""", "            pass\n"),
 ("api-bind-rev", X, """if (b := checks.bind(st, body.get("bind"))) and not engine.reverse(u):""", """if (b := checks.bind(st, body.get("bind"))):"""),
 ("api-call", X, "            bad(\"err.bad_value\")\n    if not v or v ==", "            pass\n    if not v or v =="),
 ("api-quota-again", X, """                u["quota_hit"] = u["quota_warned"] = None   # события квоты — заново""", "                pass"),
 ("api-del-self", X, "            if new == target:\n                bad(\"err.bad_outbound\")\n", ""),
 ("api-del-refs", X, "        if refs and repl is None:", "        if False:"),
 ("api-del-skip", X, """                bal["skip"] = [x for x in bal["skip"] if x != uid]""", "                pass"),
 ("api-del-strip", X, """                    c["rules"] = strip(c["rules"])""", "                    pass"),
 ("api-ports-known", X, "    (uid, ch), changed = routing.mutate_paths(fn)\n    engine.exit_ports_known(store.snapshot())", "    (uid, ch), changed = routing.mutate_paths(fn)"),
 ("api-merge-bal", X, """whole = lambda r: r["outbound"] == out and not r.get("balance")""", """whole = lambda r: r["outbound"] == out"""),
 ("api-merge-protos", X, """if mine(r) and not r.get("protos") and""", "if mine(r) and"),
 ("ck-spare-rev", K, """if v in (None, "") or pc.kind != "awg" or not pc.endpoint:     # и у обратного""", """if v in (None, "") or pc.kind != "awg":     # и у обратного"""),
 ("ck-num", K, "            or any(x[\"num\"] == num for x in st[\"upstreams\"]):", "            :"),
 # --- окно выхода (вторая порция)
 ("js-auto-socks", J_, 'const auto = (p) => kind !== "socks5" && ', 'const auto = (p) => '),
 ("js-auto-sites", J_, '!$("#u-doms").value.trim() && !defOf(p).balance.on', '!defOf(p).balance.on'),
 ("js-auto-bal", J_, "!defOf(p).balance.on && defOf(p).default === \"direct\";", "defOf(p).default === \"direct\";"),
 ("js-touch", J_, "    if (routeTouched || !u) {", "    if (true) {"),
 ("js-conf-only", J_, "    if (!u || c !== conf.trim()) body.config = c;", "    body.config = c;"),
 ("js-rev-spare", J_, '    $("#u-sparef").hidden = kind === "socks5" || reverse();', '    $("#u-sparef").hidden = kind === "socks5";'),
 ("js-rev-bind", J_, '    $("#u-bindf").hidden = reverse();', '    $("#u-bindf").hidden = false;'),
 ("js-bind-empty", J_, 'body.bind = $("#u-bindf").hidden ? "" : $("#u-bind").value;', 'body.bind = $("#u-bind").value;'),
 ("js-dead-through", J_, "const dead = !u.enabled || !(u.health || {}).healthy || quotaSwitched(u);", "const dead = false;"),
 ("js-new-kind", J_, '|| fresh) exitKind = "";', ') exitKind = "";'),
 ("js-whole", J_, "const whole = (r) => r.outbound === out && !(r.balance && r.balance.length);", "const whole = (r) => r.outbound === out;"),
 ("js-kind-lock", J_, "      b.disabled = !!u && b.dataset.v !== kind;", "      b.disabled = false;"),
 ("pb-udp-dns", B, "    return {\"udp\": bool(got) or udp_ok(timeout)}", "    return {\"udp\": udp_ok(timeout)}"),
 ("pb-http200", B, "    if b\" 200 \" not in head.split(b\"\\r\\n\", 1)[0]:", "    if False:"),
 ("sock-del", T, "            os.remove(f\"{SOCK_DIR}/{r.iface}.sock\")", "            pass"),
 ("stop-awg-only", T, "            if r.kind != \"socks5\" and tool_of(r) == \"awg\":", "            if r.kind != \"socks5\":"),
 ("tool-of", T, "    return \"wg\" if getattr(r, \"engine\", None) == \"wg\" else \"awg\"", "    return \"awg\""),
 ("then-order", T, "        self._down_tell(u[\"id\"], True)\n        self.event(\"error\"", "        self.event(\"error\""),
]
FIRST = "s31i s31j s31k s31l s51 v115 v121b shch3 s31b s31d s42 s43 s31m rules backup s32i s31c v125 v1251 v121 v122 v126 v126_l v126_t kh router ch7b ch9 shch1 shch2 exit_traffic checks".split()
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
        r = subprocess.run([sys.executable, "-m", "py_compile", f"{c}/{f}"] if f.endswith(".py") else ["node", "--check", f"{c}/{f}"], capture_output=True, text=True)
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

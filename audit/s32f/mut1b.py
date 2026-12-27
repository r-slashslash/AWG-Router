"""Держит ли тест: по одной поломке на защиту части 1б, юнит-тесты — от вероятных к остальным, до первого красного.
python3 -I mut1b.py <код> <потоков> <файл итога> [--all] [имена]   (--all — все файлы тестов, а не первые)"""
import collections, concurrent.futures as cf, os, shutil, subprocess, sys, tempfile
CODE, J, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SHARD = next((tuple(map(int, a[8:].split("/"))) for a in sys.argv if a.startswith("--shard=")), (0, 1)); REST = [a for a in sys.argv[4:] if a != "--all" and not a.startswith("--shard=")]; ALL = "--all" in sys.argv; ONLY = set(REST)
I, V, N, S, A, R = "app/engine/__init__.py", "app/engine/server.py", "app/routernet.py", "app/system.py", "awg-server/start.sh", "awg-server/router.sh"
M = [
 ("КОНТРОЛЬ", N, 'PROBE_TRIES = 3\n', 'PROBE_TRIES = 3  # контроль\n'),
 # --- проход
 ("pass-hold", I, "if self._hold_rules(t, st):\n                    self._router_ready(t)", "if True:\n                    self._router_ready(t)"),
 ("pass-ready-only-after", V, "            self._close_forward(t)\n            return False\n        finally:", "            self._close_forward(t)\n            return True\n        finally:"),
 ("pass-new-flush", I, "                        self._router_new(t)     #", "                        pass     #"),
 ("pass-stop-old", I, "                self._stop_all()\n                self._stop_sni()\n                self._stop_dns()\n                # остановили сами (новая", "                self._stop_sni()\n                self._stop_dns()\n                # остановили сами (новая"),
 ("pass-retry-zero", I, "                self._sni_retry, self._dns_retry = 0.0, 0.0\n                self.target = t", "                self.target = t"),
 ("pass-target-refresh", I, 'elif t.kind == "router":\n', 'elif False:\n'),
 ("pass-target-host", I, '            elif t.kind == "host":\n                self._follow_host(t)', '            elif False:\n                self._follow_host(t)'),
 ("pass-v6-first", I, "                try:\n                    self._sync_v6(t)        # IPv6 клиентов — сразу", "                try:\n                    pass        # IPv6 клиентов — сразу"),
 ("pass-v6-last", I, "            try:\n                self._sync_v6(t)\n            except", "            try:\n                pass\n            except"),
 ("pass-outguard", I, "                self._sync_outguard(t) ", "                pass "),
 ("pass-holdmark", I, 'present = cur.returncode == 0 and nftgen.HOLD_MARK not in (getattr(cur, "stdout", "") or "")', "present = cur.returncode == 0"),
 ("pass-present", I, "if h != self.applied_hash or not present:", "if h != self.applied_hash:"),
 ("pass-close-err", I, "                    if not present:\n                        self._close_forward(t)  # новая сеть", "                    if False:\n                        self._close_forward(t)  # новая сеть"),
 ("pass-close-hang", I, "                    if not present:\n                        self._close_forward(t)  # nft завис", "                    if False:\n                        self._close_forward(t)  # nft завис"),
 ("pass-savehold", I, "            self._pol_memo = None\n            self._save_hold(t, st)", "            self._pol_memo = None"),
 ("pass-names-back", I, "self.clients = self.srv.list_clients(t, names=False)\n                    listed = True", "self.clients = []\n                    listed = True"),
 ("pass-silent", I, "if isinstance(e, system.AwgFalling) or self._docker_silent(e):", "if isinstance(e, system.AwgFalling):"),
 ("pass-falling", I, "if isinstance(e, system.AwgFalling) or self._docker_silent(e):", "if self._docker_silent(e):"),
 ("pass-silent-once", I, 'if not getattr(self, "_docker_quiet", False):', "if True:"),
 ("pass-silent-lives", I, "HTTPException)) or not self._router_lives():", "HTTPException)):"),
 ("pass-helpers", I, "                    self._helpers_back()\n                    return", "                    return"),
 ("pass-helpers-live", I, "if d is not None and d.proc.poll() is None and not hung():\n                continue", "if False:\n                continue"),
 ("pass-events-names", I, "{t.name, system.server_of(t).name, config.ROUTER_NAME, config.WG_NAME}", "{t.name}"),
 ("pass-events-socks", I, "            names.add(config.SOCKS_NAME) ", "            pass "),
 ("pass-nat-flushed", I, "                if t.kind == \"host\" and not system.awg_is_off(t) and \\\n                        (flushed or", "                if t.kind == \"host\" and not system.awg_is_off(t) and \\\n                        (False or"),
 ("pass-nat-starting", I, '(fresh and t.is_up() and not getattr(t, "starting", bool)())', "(fresh and t.is_up())"),
 ("pass-nat-watch", I, "                self._host_nat_watch(t)         #", "                pass         #"),
 ("nat-pipefail", I, 'script = "set -o pipefail\\n" + ', 'script = "" + '),
 ("nat-watch-starting", I, "if s is not None and s.is_up() and not s.starting():", "if s is not None and s.is_up():"),
 ("nat-watch-every", I, "self._nat_watch_at = now + HOST_NAT_EVERY\n        for s", "self._nat_watch_at = now + 86400\n        for s"),
 ("others-wanted", I, "if not t.exists and not init_port and self._others_wanted(st):", "if False:"),
 ("quic-key", I, "self._quic_key, self._quic_nft = t.key, None", "self._quic_key = t.key"),
 ("labels-key", I, "self._labels_key, self._qlab_key, self._rlim_key, self._rlim_ok = t.key, None, None, None", "self._labels_key, self._rlim_ok = t.key, None"),
 ("blames", I, "        return p.returncode == 0\n\n    def _pass_done", "        return True\n\n    def _pass_done"),
 ("blames-slots", I, "            self._sniff_slots.clear()\n            self._sniff_slots.update(slots)", "            pass"),
 # --- остановка
 ("stop-hold-choice", I, "if self._hold_key and self._hold_key[1] != restore and", "if False and"),
 ("stop-web", I, "if had or self.domain_rules_on(st):", "if False:"),
 ("stop-web-had", I, "if had or self.domain_rules_on(st):", "if had:"),
 ("stop-gate53", I, "self._dns_gate(t, st, shut=True)", "pass"),
 ("tear-onetx", I, 'put = getattr(t.ns(["nft", "-f", p6], check=False, timeout=30), "returncode", 1) == 0', "put = False"),
 ("tear-hold", I, "                            self._save_router_hold(t, stay, True)", "                            pass"),
 ("tear-gate", I, "                    system.gate_open(always=True)       #", "                    pass       #"),
 ("tear-inaddr", I, "                    if stay is None:\n                        inaddr.drop()", "                    if True:\n                        inaddr.drop()"),
 ("tear-flush", I, "                routernet.flush_exits(t, ", "                (lambda *a, **k: None)(t, "),
 ("tear-dns", I, "                    self._dns_moved(t, timeout=3)", "                    pass"),
 ("tear-rexit", I, "                    revexit.fw_drop(timeout=3)", "                    pass"),
 ("tear-auto", I, "                        system.app_autostart_back()", "                        pass"),
 # --- сервер
 ("srv-grace", V, 'grace = SERVER_GRACE if t.kind == "container" else 0', "grace = 0"),
 ("srv-pauses", V, "        self._srv_next = now + SERVER_PAUSES[min(self._srv_tries, len(SERVER_PAUSES)) - 1]", "        self._srv_next = now"),
 ("srv-off", V, "        if config.DRY_RUN or system.awg_is_off(t) or \\", "        if config.DRY_RUN or \\"),
 ("srv-giveup", V, "if self._srv_tries > KERNEL_GIVE_UP and", "if False and"),
 ("wg-watch-grace", V, "if now - self._wg_down < SERVER_GRACE or now < self._wg_next:", "if now < self._wg_next:"),
 ("wg-watch-true", V, "        self.wake.set()             # пара veth и страж нового контейнера — следующим проходом, сразу\n        return True", "        self.wake.set()             # пара veth и страж нового контейнера — следующим проходом, сразу\n        return False"),
 ("prob-after", V, 'servers.get(k) in ("down", "hand") and now - since.get(k, now) >= PROBLEM_AFTER', 'servers.get(k) in ("down", "hand")'),
 ("prob-guard", V, 'shut = s is None or get("_guard_fail" + tail) == s.key', "shut = s is None"),
 ("v6-key", V, "if getattr(self, \"_v6_key\", None) == key and t.ns(\n                [\"nft\", \"list\", \"table\", \"ip6\", V6_TABLE], check=False).returncode == 0:", 'if getattr(self, "_v6_key", None) == key:'),
 ("v6-closed", V, "names = system.client_ifaces(t) + system.closed_ifaces(t)   # режим хоста: и awgw0", "names = system.client_ifaces(t)   # режим хоста: и awgw0"),
 ("close-closed", V, "f.write(closed_ruleset(system.client_ifaces(t) + system.closed_ifaces(t)))", "f.write(closed_ruleset(system.client_ifaces(t)))"),
 ("close-keep", V, "                return                  # прежний набор панели стоит — он и действует", "                pass                  # прежний набор панели стоит — он и действует"),
 ("shut-fail", V, 'raise system.SysError((r.stderr or r.stdout or "nft").strip()[-300:])', "return"),
 ("ready-fresh-neigh", V, 'srv.ns(["ip", "neigh", "flush", "to", lay["ready"]], check=False, timeout=10)', "pass"),
 ("ready-old-route", V, 'cmds.append(f"route del {dst} via {via} dev {t.iface}")', "pass"),
 ("ready-off", V, 'off = [lay["awg"]] if system.awg_is_off(t) else []', "off = []"),
 ("new-unread", V, "        if not t.client_net() and not system.awg_absent(t):\n            return ", "        if False:\n            return "),
 ("new-all", V, "        for n, _ in system.input_nets(t):\n            routernet.flush_unnatted(t, n)", "        for n, _ in system.input_nets(t)[:1]:\n            routernet.flush_unnatted(t, n)"),
 ("out-nets", V, "for n, _ in system.input_nets(t)] + ([net] if net else [])))\n        key = (nets, tuple(bridges))", "for n, _ in system.input_nets(t)]))\n        key = (nets, tuple(bridges))"),
 ("out-fact", V, 'if key == getattr(self, "_out_key", None) and routernet.outguard_present():', 'if key == getattr(self, "_out_key", None):'),
 ("guard-nosub", V, 'self._guard_closed(srv, Msg("srv.no_address"), proto)', "pass"),
 ("guard-err", V, "self._guard_closed(srv, msg_of(e), proto)", "pass"),
 ("guard-err-ret", V, "self._guard_closed(srv, msg_of(e), proto)   # и закрытый страж, не NAT входа мимо маршрутизатора (Ф1-01)\n            return", "self._guard_closed(srv, msg_of(e), proto)   # и закрытый страж, не NAT входа мимо маршрутизатора (Ф1-01)"),
 ("guard-said", V, "        if getattr(self, attr, None) != srv.key:\n            setattr(self, attr, srv.key)", "        if True:\n            setattr(self, attr, srv.key)"),
 ("guard-gone", V, "            gone = self._guard_gone(srv, file_text if own else None, lin, lay[\"ready\"], c2c=c2c, direct=direct)", "            gone = None"),
 ("guard-gone-file", V, "            return \"the file\"\n        return None", "            return None\n        return None"),
 ("guard-gone-rule", V, '                return "the route rule"', "                pass"),
 ("guard-gone-route", V, '                return "the route"', "                pass"),
 ("guard-gone-pref", V, '                    return f"the rule {pref}"', "                    pass"),
 ("guard-gone-way", V, '                return "the way to the router (the guard is a closed one)"\n            if f"lookup', '                pass\n            if f"lookup'),
 ("guard-pending", V, "                if system.gate_pending():\n                    system.gate_open", "                if False:\n                    system.gate_open"),
 ("guard-always", V, "system.gate_open(always=new_input, ports=system.input_ports(srv))", "system.gate_open(ports=system.input_ports(srv))"),
 ("guard-ports", V, "system.gate_open(always=new_input, ports=system.input_ports(srv))", "system.gate_open(always=new_input)"),
 ("guard-left", V, "            self._gate_left(system.input_ports(srv))", "            pass"),
 ("guard-left-wg", V, "left = system.gate_ports() - set(mine) - keep", "left = system.gate_ports() - set(mine)"),
 ("guard-clean", V, "                self._clean_input(srv, flush=not had)", "                pass"),
 ("guard-clean-had", V, "                self._clean_input(srv, flush=not had)", "                self._clean_input(srv, flush=True)"),
 ("guard-flushwg", V, "                routernet.flush_clients(srv)    # записи, начатые до стража", "                pass    # записи, начатые до стража"),
 ("guard-dns", V, "            routernet.flush_dns(srv, [subnet])  # прежний страж", "            pass  # прежний страж"),
 ("guard-cap", V, "own = srv.sets_own_rules() or (isinstance(srv, system.ContainerTarget) and srv.guard_capable())", "own = srv.sets_own_rules()"),
 ("guard-v6", V, 'srv.ns(["nft", "-f", path6], check=False, timeout=30)', "pass"),
 ("guard-sysctl", V, 'for kv in ("net.ipv4.ip_forward=1", "net.ipv4.conf.all.rp_filter=2", "net.ipv4.conf.default.rp_filter=2"):', "for kv in ():"),
 ("guard-idx", V, "key = (srv.key, file_text, lin, idx)\n        if key == getattr(self, \"_guard_key\" + sfx, None):", "key = (srv.key, file_text, lin)\n        if key == getattr(self, \"_guard_key\" + sfx, None):"),
 ("hold-key-restore", V, "key = (self.applied_hash, restore, t.key, self.strict(st))", "key = (self.applied_hash, t.key, self.strict(st))"),
 ("hold-key-strict", V, "key = (self.applied_hash, restore, t.key, self.strict(st))", "key = (self.applied_hash, restore, t.key)"),
 ("hold-holding", V, "        self._holding = threading.get_ident()\n        try:\n            return self.build_ruleset(t, st, None, hold=True, iface=iface)", "        try:\n            return self.build_ruleset(t, st, None, hold=True, iface=iface)"),
 ("hold-wg", V, "                        t.write_file(wgp[0], text, 0o600)", "                        pass"),
 ("hold-restore-del", V, "                            os.unlink(t.host_path(p))\n                        except FileNotFoundError:\n                            pass\n                    if wgp:", "                            pass\n                        except FileNotFoundError:\n                            pass\n                    if wgp:"),
 ("hold-unknown", V, "                self._hold_unknown = t.key\n                return None", "                pass"),
 ("auto-unknown", V, '            if getattr(self, "_hold_unknown", None) == t.key:\n                return ', '            if False:\n                return '),
 ("auto-installer", V, "if not got or selfupdate.installer_running():", "if not got:"),
 ("auto-gone", V, "                if start is None and t.gone():\n                    return ", "                if False:\n                    return "),
 ("wghost-after", V, "        if config.WG_IFACE not in getattr(self, \"_applied_ifaces\", ()):\n            return                          # правила с awgw0", "        if False:\n            return                          # правила с awgw0"),
 ("awghost-after", V, 'if t.iface not in getattr(self, "_applied_ifaces", ()) or t.iface in getattr(self, "_applied_closed", ()):', "if False:"),
 # --- routernet
 ("rn-ready-aux", N, '"AuxiliaryAddresses": {"ready": lay["ready"]}', '"AuxiliaryAddresses": {}'),
 ("rn-internal", N, '"Internal": True, "CheckDuplicate"', '"Internal": False, "CheckDuplicate"'),
 ("rn-restart", N, '"RestartPolicy": {"Name": "always"}, "CapAdd"', '"RestartPolicy": {"Name": "no"}, "CapAdd"'),
 ("rn-forward", N, '"Sysctls": {"net.ipv4.ip_forward": "1", ', '"Sysctls": {'),
 ("rn-probe-net", N, 'if not ok and _probe.get("failed") and info and info.get("Driver") == "macvlan" and info.get("Containers"):', "if False:"),
 ("rn-foreign", N, '                raise system.SysError(Msg("sys.link_foreign", name=config.LINK_NAME))\n            subnet = pick', '                pass\n            subnet = pick'),
 ("rn-br-nf", N, '    system.run([*ns, "sysctl", "-e", "-qw", ', '    (lambda *a, **k: None)([*ns, "sysctl", "-e", "-qw", '),
 ("rn-br-mac", N, 'VETH_NAME, "address", _bridge_mac(), "type", "bridge"]', 'VETH_NAME, "type", "bridge"]'),
 ("rn-409", N, 'if "HTTP 409" not in str(e):\n                raise', "raise"),
 ("rn-ends", N, "    _drop_ends(router_pid, input_pid, key)\n    a, b =", "    a, b ="),
 ("rn-neigh", N, '    system.run([*rns, "ip", "neigh", "flush", "to", ip], check=False, timeout=10)', "    pass"),
 ("g-nexthop", N, 'oifname "{link}" rt ip nexthop {ready} accept\']\n    post', 'oifname "{link}" accept\']\n    post'),
 ("g-snat", N, "post = [f'\\t\\toifname \"{link}\" ip saddr {subnet} snat to ip saddr']", "post = []"),
 ("g-reject", N, "    fwd += [f'\\t\\tiifname \"{w}\" reject with icmp type admin-prohibited',", "    fwd += [f'\\t\\tiifname \"{w}\" accept',"),
 ("g-link-new", N, "            f'\\t\\tiifname \"{link}\" drop']\n    dns = \"\"\n    if dns_to:\n        dns = (\"\\tchain g_dns {\\n\\t\\ttype nat hook prerouting", "            f'\\t\\tiifname \"{link}\" accept']\n    dns = \"\"\n    if dns_to:\n        dns = (\"\\tchain g_dns {\\n\\t\\ttype nat hook prerouting"),
 ("g-input", N, "            f'\\t\\tiifname \"{link}\" drop\\n\\t}}\\n'\n            \"\\tchain g_post", "            f'\\t}}\\n'\n            \"\\tchain g_post"),
 ("g-way", N, "    return f'oifname \"{link}\" rt ip nexthop {ready} accept' in (p.stdout or \"\")", "    return True"),
 ("g-close-standing", N, "        if guard_standing(srv):\n            return False", "        pass"),
 ("g-off-order", N, "    flush_clients(srv)\n    srv.ns([\"nft\", \"delete\", \"table\", \"ip\", GUARD_TABLE], check=False)", "    srv.ns([\"nft\", \"delete\", \"table\", \"ip\", GUARD_TABLE], check=False)\n    flush_clients(srv)"),
 ("rest-lo", N, "oifname != {{ \"{link}\", \"lo\" }} masquerade", "oifname != \"{link}\" masquerade"),
 ("rest-tx", N, 'return (f"table ip {T}\\ndelete table ip {T}\\ntable ip {T} {{\\n"\n            "\\tchain c_postrouting', 'return (f"table ip {T} {{\\n"\n            "\\tchain c_postrouting'),
 ("out-br", N, "oifname != {{ {br} }} ip saddr {{ {nets} }} counter drop", "ip saddr {{ {nets} }} counter accept"),
 ("near-shape", N, 'or set(rule) - {"priority", "src", "dst", "dstlen", "table", "protocol"}', ""),
 ("tun-off", N, "    tunnels_off(info)\n    system.docker_api(\"DELETE\", f\"/containers/{q(config.ROUTER_NAME)}?force=1\", timeout=60)\n    log.info", "    system.docker_api(\"DELETE\", f\"/containers/{q(config.ROUTER_NAME)}?force=1\", timeout=60)\n    log.info"),
 # --- system: цель, ворота
 ("gate-type-local", S, "udp dport @ports fib daddr type local drop", "udp dport @ports drop"),
 ("gate-was", S, "        _gate_put(was | set(ports))", "        _gate_put(set(ports))"),
 ("gate-docker", S, "            ports = _udp_ports(info)\n            gate_close(ports)\n        try:\n            docker_api(\"POST\", f\"/containers/{urllib.parse.quote(self.name)}/{action}\", timeout=40)", "            ports = _udp_ports(info)\n        try:\n            docker_api(\"POST\", f\"/containers/{urllib.parse.quote(self.name)}/{action}\", timeout=40)"),
 ("gate-refused", S, "        except SysError:\n            gate_open(ports=ports)          # только свои", "        except SysError:\n            pass          # только свои"),
 ("gate-late", S, "        except SysError:\n            gate_open(ports=ports)          # только свои", "        except (SysError, OSError):\n            gate_open(ports=ports)          # только свои"),
 ("gate-app", S, "            _app_kicked[name] = time.time()\n            gate_close(ports)", "            _app_kicked[name] = time.time()"),
 ("gate-remember", S, '        _gate["ports"], _gate["on"] = set(_gate.get("ports") or ()) | set(mine), True\n        return', "        return"),
 ("gate-table-gone", S, 'if left.returncode == 0 and "elements" not in (left.stdout or ""):', "if left.returncode == 0:"),
 ("disc-close", S, "                routernet.close_input(srv)  # вход работает", "                pass  # вход работает"),
 ("disc-first", S, '        docker_get("/containers/json?all=1")        # Docker молчит', '        pass        # Docker молчит'),
 ("disc-ready-app", S, "start_app_container(ready=_router_up)", "start_app_container()"),
 ("rt-busy", S, "lay = routernet.ensure_link(busy=lambda: [n for n in [_client_net(srv), _wg_subnet()] if n])", "lay = routernet.ensure_link()"),
 ("rt-bridge-off", S, "        if lay.get(\"driver\") == \"veth\":\n            routernet.ensure_bridge(lay, pid)", "        pass"),
 ("rt-drop-veth", S, '    if lay.get("from") == "veth":', "    if False:"),
 ("closed-wg", S, "    if config.WG_IFACE not in mine:\n        out.append(config.WG_IFACE)", "    pass"),
 ("closed-socks", S, 'if config.SOCKS_IFACE not in mine and os.path.isdir(f"/sys/class/net/{config.SOCKS_IFACE}"):', "if False:"),
 ("closed-awg", S, "    out = [t.iface] if awg_is_off(t) else []\n    mine", "    out = []\n    mine"),
 ("nets-off", S, "        net = None if awg_is_off(t) else t.client_net()\n    except Exception:  # noqa: BLE001\n        net = None\n    if net:\n        out.append((net, t.link[\"awg\"]))", "        net = t.client_net()\n    except Exception:  # noqa: BLE001\n        net = None\n    if net:\n        out.append((net, t.link[\"awg\"]))"),
 ("sock-host", S, "[config.DOCKER_SOCK_HOST] if self._path == config.DOCKER_SOCK_MOUNT else []", "[]"),
 ("unit-hold", S, "! nft list table ip {config.NFT_TABLE} >/dev/null 2>&1 && nft -f", "nft -f"),
 # --- скрипты
 ("sh-closed", A, '    closed "$IFC" || CLOSED_FAILED=1\n  fi', "  fi"),
 ("sh-guard6", A, '  [ -f "$GUARD6" ] && { nft -f "$GUARD6" 2>/dev/null || echo "AWG Router guard: IPv6 rules were not applied"; }', "  :"),
 ("sh-rule", A, '    ip rule add pref "$RT" from "$SUB" iif "$IFC" lookup "$RT"', "    :"),
 ("sh-c2c", A, '    [ "$C2C" = 1 ] && ip rule add', "    ip rule add"),
 ("sh-wg-closed", A, '  closed "$IFACE" || CLOSED_FAILED=1\n  GUARDED=1\nelse', "  GUARDED=1\nelse"),
 ("sh-wg-nostart", A, '  if [ "${CLOSED_FAILED:-0}" = 1 ]; then', "  if false; then"),
 ("sh-invalid", A, "  iptables -A FORWARD -i awg0 -m state --state INVALID -j DROP", "  :"),
 ("sh-guarded", A, '[ "${GUARDED:-0}" = 1 ] && exec tail -f /dev/null', ":"),
 ("sh-hold", A, '    nft -f "$HOLD" || echo "AWG Router rules were not applied"', "    :"),
 ("sh-hold6", A, '    nft -f "$HOLD6" 2>/dev/null || echo "AWG Router IPv6 rules were not applied"', "    :"),
 ("sh-wan", A, "case \" $OUTS \" in *\" $WAN \"*) ;; *) OUTS=\"$OUTS $WAN\" ;; esac", ":"),
 ("sh-arping", A, '    arping -q -U -c 2 -I "$LINK" -s "$IN" "$IN" >/dev/null 2>&1 &', "    :"),
 ("rs-ok", R, 'if [ "$ok" = 1 ]; then', "if true; then"),
 ("rs-mac", R, 'if [ -z "$mac" ] || ! ip link set dev "$LINK" address "02:$mac" 2>/dev/null; then', "if false; then"),
 ("rs-v6", R, 'nft -f - 2>/dev/null || echo "AWG Router IPv6 rules were not applied"', "cat >/dev/null"),
 ("rs-routes", R, '    [ -n "$net" ] && [ -n "$via" ] && ip route replace "$net" via "$via" dev "$LINK"', "    :"),
 ("rs-trap", R, "trap leave TERM INT", ":"),
 ("rs-arping", R, '    arping -q -U -c 2 -I "$LINK" -s "$AWGR_READY_IP" "$AWGR_READY_IP" >/dev/null 2>&1 || true', "    :"),
]
FIRST = "router installer env vps f f2 kh ts ts2 awgoff awgoff2 away away2 wg wg2 wg2b wg3 wg3b wg3c shch1 shch3 sh1 sh3 ch2 ch3 ch3b ch4 ch4b ch5 ch6 ch7 ch8 ch9 yu1 yu2 yu3 yu4 socks socks3 socks4 socks5 socks6 socksbox p2b p2c p2d p2e p2g dns s31b s31d s31f s31h s31i s31l s31m s42 s43 s32c s32f s32g s32j s32k kold oneimage newinstall v126_l v126_l2 v126_l3 v126_t v126_u v125 v125_fix v125_z v125_p31 v125_p31d v125_p31e v125_p31zh v1231 v124_rules v123 v122 v121 v121b v121c v121d v121e v121f v121g v121h v121i v120 v119 v118 v117 core rules".split()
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

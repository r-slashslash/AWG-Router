"""Держит ли тест: по одной поломке на защиту части 6а (серверы AmneziaWG и WireGuard). python3 -I mut6a.py <код> <потоков> <файл итога> [--all] [--shard=k/n] [имена]"""
import collections, concurrent.futures as cf, os, shutil, subprocess, sys, tempfile
CODE, J, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SHARD = next((tuple(map(int, a[8:].split("/"))) for a in sys.argv if a.startswith("--shard=")), (0, 1)); REST = [a for a in sys.argv[4:] if a != "--all" and not a.startswith("--shard=")]; ALL = "--all" in sys.argv; ONLY = set(REST)
A,W,PR,CP,U,ES,SY,AP,JS,SH="app/awgserver.py","app/wginput.py","app/protos.py","app/cps.py","app/users.py","app/engine/server.py","app/system.py","app/api/server.py","app/static/js/server.js","awg-server/start.sh"
M=[
 ("КОНТРОЛЬ",A,"DIAL_KEEPALIVE = \"25\"  ","DIAL_KEEPALIVE  = \"25\"  "),
 # --- файл сервера
 ("conf-iface-same",A,"return self.iface == other.iface and self.commented == other.commented","return self.iface == other.iface"),
 ("conf-strip-disabled",A,"            if not p.enabled:\n                continue\n            out.append(\"\")","            out.append(\"\")"),
 ("conf-strip-quick",A,"for k, v in self.iface if k.lower() not in QUICK_ONLY]\n        for p","for k, v in self.iface]\n        for p"),
 ("conf-strip-extra",A,"            out += [f\"{k} = {v}\" for k, v in p.extra if k.lower() not in QUICK_ONLY]\n",""),
 ("conf-cr",A,"(text or \"\").replace(\"\\r\", \"\")","(text or \"\")"),
 ("conf-disabled-end",A,"        if not line:\n            if disabled_block:\n                close_peer()\n                disabled_block = False\n            continue","        if not line:\n            continue"),
 ("conf-nextip-self",A,"        if net:\n            out.add(str(net.ip))\n        return out","        return out"),
 ("conf-fits",A,"return not any(ip in mine.network and ip not in his.network for ip in ips)","return True"),
 ("par-int-max",A,"            if int(v) > INT_MAX.get(k, 65535):","            if False:"),
 ("par-hrange",A,"limit = 2 ** 32 - 1 if kind == \"hrange\" else 65535","limit = 2 ** 32 - 1"),
 ("par-jmin-jmax",A,"    if jmin and jmax and int(jmin) > int(jmax):","    if False:"),
 ("par-jmax-big",A,"    if jmax and int(jmax) > 1280:","    if False:"),
 ("par-s1-s2",A,"    if s1 and s2 and int(s1) + 56 == int(s2):","    if False:"),
 ("par-overlap",A,"            if a[0] <= b[1] and b[0] <= a[1]:","            if a[0] < b[1] and b[0] < a[1]:"),
 ("par-digits",A,"if not (v.isascii() and v.isdigit()) or int(v) > 65535:","if not v.isdigit() or int(v) > 65535:"),
 ("par-junk-nl",A,"            if \"\\n\" in v or len(v) > 8000:","            if len(v) > 8000:"),
 ("par-side",A,"               if side == \"server\")","               if side == \"client\")"),
 ("gen-s1-s2",A,"        if s1 + 56 != s2:\n            break","        break"),
 ("new-subnet29",A,"    if net.version != 4 or net.network.prefixlen > 29:","    if net.version != 4:"),
 ("retarget",A,"            sc.set(k, v.replace(f\"-s {old_cidr} \", f\"-s {new_cidr} \"))\n",""),
 ("hooks-all-lines",A,"    up = \" ; \".join(v for k, v in sc.iface if k == \"PostUp\")","    up = sc.get(\"PostUp\")"),
 ("hooks-parts-quote",A,"        elif c in \"'\\\"\":\n            q = c\n","        elif False:\n            q = c\n"),
 ("safe-hooks",A,"    sc.iface = [(k, v) for k, v in sc.iface if k not in HOOK_KEYS]\n    net = sc.network\n","    net = sc.network\n"),
 ("one-line-host",A,"    if len(prof.host.splitlines()) > 1 or prof.host.endswith(LINE_BREAKS):","    if False:"),
 ("url-host-v6",A,"    return f\"[{h}]\" if v6 and brackets else h","    return h"),
 # --- маскировка I1–I5
 ("cps-max",CP,"    if total > MAX_PACKET:","    if False:"),
 ("cps-case",CP,"        name, _, arg = tok[1:-1].strip().partition(\" \")","        name, _, arg = tok[1:-1].strip().lower().partition(\" \")"),
 ("cps-engine-only",CP,"        if name in ENGINE_ONLY:","        if False:"),
 ("cps-t-arg",CP,"            if arg:\n                raise CPSError(Msg(\"srv.cps_num\", key=key, tag=\"<t>\"))\n",""),
 ("cps-n0",CP,"not 1 <= int(arg) <= MAX_TAG","not 0 <= int(arg) <= MAX_TAG"),
 ("cps-text",CP,"        if not (tok.startswith(\"<\") and tok.endswith(\">\") and len(tok) > 2):\n            raise CPSError(Msg(\"srv.cps_text\", key=key))","        if not (tok.startswith(\"<\") and tok.endswith(\">\") and len(tok) > 2):\n            continue"),
 # --- протоколы
 ("on-bad-value",PR,"    v = section(st, proto).get(switch_key(proto), dflt)\n    return v if isinstance(v, bool) else dflt","    v = section(st, proto).get(switch_key(proto), dflt)\n    return bool(v)"),
 ("c2c-bad-value",PR,"    return v if isinstance(v, bool) else DEFAULT_C2C.get(proto, False)","    return bool(v)"),
 ("copy-keeps",PR,"            if k not in dst:\n                dst[k] = _clone(src[k])","            if True:\n                dst[k] = _clone(src[k])"),
 ("copy-only-wg",PR,"    if proto not in COPY_TO:\n        return False\n",""),
 # --- вход WireGuard
 ("wg-port-exits",W,"(EXIT_PORTS if exits is None else exits) or","() or"),
 ("wg-port-own",W," or OWN_PORTS.get(port, frozenset()) - {proto}:",":"),
 ("wg-port-dns",W,"    if port in system.AWG_RESERVED:\n        return Msg(\"srv.port_dns\", port=port)\n",""),
 ("wg-port-used",W,"        if not socksbox.give_way(port):\n            return Msg(\"srv.port_busy\", port=port)\n","        socksbox.give_way(port)\n"),
 ("wg-pick-avoid",W,"    bad = set(system.AWG_AVOID) | ","    bad = "),
 ("wg-pick-exits",W," | EXIT_PORTS | set(OWN_PORTS)",""),
 ("wg-own-net-docker",W,"            if n[0].overlaps(d):\n                return str(d)","            if n[0].overlaps(d):\n                return None"),
 ("wg-own-net-addr",W,"        if i.ip in n[0] and name not in skip and not _OWN_IF.fullmatch(name):","        if False:"),
 ("wg-own-net-panel",W," and name not in skip and not _OWN_IF.fullmatch(name):",":"),
 ("wg-set-guard",W,"        for g in (routernet.GUARD_NAME, routernet.GUARD6_NAME):\n            try:\n                os.unlink(_panel(hd, g.format(iface=config.WG_IFACE)))\n            except FileNotFoundError:\n                pass\n    _write","        pass\n    _write"),
 ("wg-set-hooks",W,"        if host_mode:\n            awgserver.safe_hooks(sc, host_mode=True)\n        for g","        for g"),
 ("wg-body-healthcheck",W,"\"Cmd\": [], \"Healthcheck\": {\"Test\": [\"NONE\"]},","\"Cmd\": [],"),
 ("wg-body-rp",W,"                        \"net.ipv4.conf.all.rp_filter\": \"2\", \"net.ipv4.conf.default.rp_filter\": \"2\"},","                        },"),
 ("wg-body-log",W,", \"LogConfig\": {\"Type\": \"none\"},",","),
 ("wg-bad-conf",W,"            raise system.SysError(Msg(\"sys.wg_bad_conf\", file=os.path.join(hd, f\"{config.WG_IFACE}.conf\")))\n","            pass\n"),
 ("wg-waiting",W,"        if not awg_net:\n            done.append(\"waiting\")\n            return None\n",""),
 ("wg-stop-policy-first",W,"        system.docker_api(\"POST\", f\"/containers/{q}/update\", body={\"RestartPolicy\": {\"Name\": \"no\"}}, timeout=30)\n        changed = True\n","        changed = True\n"),
 ("wg-ensure-hooks",W,"        awgserver.safe_hooks(sc, host_mode=False)\n        _write(_panel(hd, f\"{config.WG_IFACE}.conf\"), sc.render(), 0o600)\n","        pass\n"),
 ("wg-ensure-guard",W,"        _write(gpath, guard_text(net), 0o600)\n","        pass\n"),
 ("wg-ensure-image",W," or (want and info.get(\"Image\") != want)):","):"),
 ("wg-ensure-link",W,"        routernet.connect(config.WG_NAME, lay[\"wg\"], info)\n","        pass\n"),
 ("wg-ensure-always",W,"        system.docker_api(\"POST\", f\"/containers/{q}/update\", body={\"RestartPolicy\": {\"Name\": \"always\"}}, timeout=30)\n","        pass\n"),
 ("wg-unit-hold",W,"[ -f \"$$0\" ] && nft -f \"$$0\" && exit 0; echo \"AWG Router: no rules of the panel - the WireGuard server waits for the panel\" >&2; exit 1'","[ -f \"$$0\" ] && nft -f \"$$0\"; exit 0'"),
 ("wg-unit-arg",W,".replace(\"%\", \"%%\").replace(\"$\", \"$$\")",""),
 ("wg-host-hooks",W,"    if sc.get(\"PostUp\") != awgserver.nat_hooks(net)[0]:","    if False:"),
 ("wg-host-up",W,"    if not up:\n        _host([\"systemctl\", \"stop\", \"--no-block\"","    if why:\n        _host([\"systemctl\", \"stop\", \"--no-block\""),
 ("wg-host-ufw",W,"        system.open_firewall_udp(srv, awgserver.parse(srv.read_file(srv.conf_path) or \"\").port)\n","        pass\n"),
 # --- «Сохранить»
 ("up-switch-type",U,"            awg_on = check_flag(body[\"awg_on\"]) if","            awg_on = bool(body[\"awg_on\"]) if"),
 ("up-params-type",U,"                if body[\"params\"] is not None and not isinstance(body[\"params\"], dict):\n                    raise UserError(Msg(\"err.bad_value\"))      # строка или список — 400, а не 500\n",""),
 ("up-merged-check",U,"                awgserver.validate_params({k: v for k, v in merged.items()})\n",""),
 ("up-hand-params",U,"                    if hand:\n                        raise refuse(\"params\")\n",""),
 ("up-restart-off",U,"                    restart = not off                   # выключенному","                    restart = True                   # выключенному"),
 ("up-port-int",U,"            if isinstance(raw, bool) or not (isinstance(raw, int)","            if not (isinstance(raw, int)"),
 ("up-port-wg",U,"others=[wsc.port if wsc else None, self._socks_port()], proto=\"awg\")","others=[self._socks_port()], proto=\"awg\")"),
 ("up-port-socks",U,"others=[wsc.port if wsc else None, self._socks_port()], proto=\"awg\")","others=[wsc.port if wsc else None], proto=\"awg\")"),
 ("up-subnet-locked",U,"                if sc.peers:\n                    raise UserError(Msg(\"srv.subnet_locked\"))\n                if hand:","                if hand:"),
 ("up-subnet-container",U,"                if not self.subnet_follows_conf(t):\n                    raise UserError(Msg(\"srv.subnet_container\"))\n",""),
 ("up-drop-nat",U,"                if drop_nat:\n                    t.native([\"sh\", \"-c\", awgserver.drop_nat_cmd(drop_nat)], check=False, timeout=30)\n",""),
 ("up-note-last",U,"                if srv_changed:\n                    system.awg_off_note(last_text)\n",""),
 ("up-down-record",U,"                    system.awg_switch_off_container(t.name)\n                if srv_changed:","                    pass\n                if srv_changed:"),
 ("up-turn-first",U,"                self._awg_turn(t, False)\n                turn = False\n                t = self._off_target(t)","                turn = True"),
 ("wr-restart-back",U,"                self._put_back(t, old_conf, old_rows)\n                try:\n                    t.restart()","                try:\n                    t.restart()"),
 ("wr-port-back",U,"                if t.kind != \"container\":           # контейнер сам вернул прежний конфиг вместе с собой\n                    self._put_back(t, old_conf, None)\n","                if t.kind != \"container\":           # контейнер сам вернул прежний конфиг вместе с собой\n"),
 ("wr-sync-back",U,"                self._put_back(t, old_conf, old_rows)\n                raise\n            self._relist(t)","                raise\n            self._relist(t)"),
 ("wr-ufw",U,"                system.open_firewall_udp(t, port[1])\n","                pass\n"),
 ("wr-odd-names",U,"            t.write_file(keep, old_rows, 0o600)\n","            pass\n"),
 ("wgu-port-held",U,"others=[awg_port, self._socks_port(), *system.awg_held_ports()], proto=\"wg\")","others=[awg_port, self._socks_port()], proto=\"wg\")"),
 ("wgu-port-awg",U,"others=[awg_port, self._socks_port(), *system.awg_held_ports()], proto=\"wg\")","others=[self._socks_port(), *system.awg_held_ports()], proto=\"wg\")"),
 ("wgu-locked",U,"                if sc.peers:\n                    raise UserError(Msg(\"srv.subnet_locked\"))\n                net = self._subnet_ok(body[\"address\"], \"wg\")","                net = self._subnet_ok(body[\"address\"], \"wg\")"),
 ("wgu-live",U,"                if self.e.wg_on(st):\n                    self._wg_live(","                if False:\n                    self._wg_live("),
 ("wgu-sync-now",U,"                self.e._sync_wg_input(t, st)        # сразу: выключили — вход остановлен до ответа\n","                pass\n"),
 ("wgu-off-fail",U,"                if not on and isinstance(why, (str, Msg)):","                if False:"),
 ("wgl-back",U,"        log.warning(\"WireGuard input did not come up: the previous config is back\")\n        wginput.put_back(hd, old)\n","        log.warning(\"WireGuard input did not come up: the previous config is back\")\n"),
 ("wgl-host-back",U,"            log.warning(\"WireGuard server did not come up: the previous config is back\")\n            wginput.put_back(hd, old)\n","            log.warning(\"WireGuard server did not come up: the previous config is back\")\n"),
 ("wgl-host-nat",U,"                    w.native([\"sh\", \"-c\", awgserver.drop_nat_cmd(drop_net)], check=False, timeout=30)\n","                    pass\n"),
 ("wgl-host-ufw",U,"                    system.open_firewall_udp(w, sc.port)\n","                    pass\n"),
 ("sub-link",U,"        if link and wginput.clash(net, link):\n            return \"link\", link\n",""),
 ("sub-held",U,"                for h in system.awg_held_nets():\n                    if h != n:\n                        out.append((p, ipaddress.ip_network(h, strict=False)))\n",""),
 ("sub-services",U,"        not any(net.overlaps(x) for x in NOT_FOR_CLIENTS)","        True"),
 ("init-exists",U,"            if t.exists and not system.awg_absent(t):\n                raise UserError(Msg(\"srv.already_exists\"))\n",""),
 ("init-auto",U,"            if bad and not auto:\n                raise UserError(bad)\n",""),
 ("init-off",U,"generate_params(True), start=on)","generate_params(True), start=True)"),
 ("keep-range",U,"not int(m.group(1)) <= int(m.group(2)) <= 65535)","not int(m.group(2)) <= 65535)"),
 ("mtu-low",U,"    if not 1100 <= mtu <= 1500:","    if not mtu <= 1500:"),
 # --- API
 ("api-known",AP,"                if k not in ServerManager.KEYS[p] and","                if False and"),
 ("api-empty-addr",AP,"                if k == \"address\" and not sub[k]:\n                    bad(\"srv.bad_subnet\", field=f)      # пустая подсеть — ошибка, а не «сохранено» (Ч6.33)\n",""),
 ("api-ask-first",AP,"            if ask:\n                return {\"confirm\": ask}\n            body = {k: v for k, v in body.items() if k != \"confirm\"}","            body = {k: v for k, v in body.items() if k != \"confirm\"}"),
 ("api-choice",AP,"    if choice not in (\"kernel\", \"go\"):\n        bad(\"err.bad_value\")\n",""),
 # --- присмотр
 ("w-off",ES,"            self.server_restart_at = None\n            self._srv_up = True\n            self._srv_down, self._srv_tries, self._srv_next = None, 0, 0.0\n            return False\n        now","            pass\n        now"),
 ("w-grace",ES,"        if now - self._srv_down < grace or now < self._srv_next:","        if now < self._srv_next:"),
 ("w-pauses",ES,"        if now - self._srv_down < grace or now < self._srv_next:","        if now - self._srv_down < grace:"),
 ("w-module",ES,"        if self._srv_tries > KERNEL_GIVE_UP and self.module_info()","        if False and self.module_info()"),
 ("w-module-twice",ES," and not kernelmod.load().get(\"disabled\"):\n            self._drop_module()",":\n            self._drop_module()"),
 ("w-wake",ES,"        self.wake.set()\n        return True\n\n    # --------------------------------------------------- что не работает","        return True\n\n    # --------------------------------------------------- что не работает"),
 ("w-wg-grace",ES,"        if now - self._wg_down < SERVER_GRACE or now < self._wg_next:","        if now < self._wg_next:"),
 ("w-wg-pauses",ES,"        if now - self._wg_down < SERVER_GRACE or now < self._wg_next:","        if now - self._wg_down < SERVER_GRACE:"),
 ("w-wg-old",ES,"            t.wg = None             # перезапущен панелью","            pass             # перезапущен панелью"),
 ("sw-host-rules",ES,"        if config.WG_IFACE not in getattr(self, \"_applied_ifaces\", ()):\n            return                          # правила с awgw0 ещё не стоят: не раньше них\n",""),
 ("sw-awg-rules",ES,"        if t.iface not in getattr(self, \"_applied_ifaces\", ()) or t.iface in getattr(self, \"_applied_closed\", ()):\n            return                          # правила с открытым awg0 ещё не стоят: не раньше них\n",""),
 ("sw-awg-closed",ES,"        if t.iface not in getattr(self, \"_applied_ifaces\", ()) or t.iface in getattr(self, \"_applied_closed\", ()):","        if t.iface not in getattr(self, \"_applied_ifaces\", ()):"),
 ("sw-retry-forget",ES,"                self._wg_retry = 0.0                    # включат снова — это новая попытка, а не повтор той, что не удалась\n",""),
 ("sw-clash",ES,"        if self._wg_clash(t, t.client_net(), hd, wginput.stop):\n            return\n",""),
 ("sw-clash-host",ES,"        if self._wg_clash(t, system._client_net(t), hd, wginput.stop_host):\n            return\n",""),
 ("eng-off-start",ES,"                        if not off:\n                            system.server_of(t).start()","                        system.server_of(t).start()"),
 ("eng-stop-exits",ES,"                    self._stop_awg()                       # туннели выходов на модуле держат его\n                    system.server_of(t).stop()","                    system.server_of(t).stop()"),
 ("eng-btn-off",ES,"                raise system.SysError(s.off_msg())\n            if s.kind == \"host\"","                pass\n            if s.kind == \"host\""),
 ("busy-exits",ES,"            try:\n                busy.append(self.parsed(u).address)\n            except Exception:  # noqa: BLE001\n                continue\n","            continue\n"),
 ("busy-held",ES,"*system.awg_held_nets()]    # и","]    # и"),
 # --- system.py: выключатель и пересоздание
 ("off-rec-first",SY,"        awg_off_save(rec)                               # сначала запомнить: иначе вернуть было бы нечего\n","        pass\n"),
 ("off-closed-guard",SY,"                os.replace(path + \".tmp\", path)\n    if cur != \"no\":","                pass\n    if cur != \"no\":"),
 ("off-policy",SY,"            docker_api(\"POST\", f\"/containers/{q}/update\", body={\"RestartPolicy\": {\"Name\": \"no\"}})\n        else:\n            app_autostart_off(name)","            pass\n        else:\n            app_autostart_off(name)"),
 ("off-gate",SY,"    if rest and not gate_has(rest):\n        gate_close(rest)\n",""),
 ("off-alien",SY,"    alien = [] if stopped else [p for p in ports if p in udp_held()]","    alien = []"),
 ("off-was-always",SY,"        was = \"always\" if cur == \"no\" else","        was = cur if cur == \"no\" else"),
 ("on-guard",SY,"        if own:\n            _open_guard(name, cur, lay)\n        pending","        pending"),
 ("on-policy",SY,"            policy_back()\n            ports = [] if own else _udp_ports(info)","            ports = [] if own else _udp_ports(info)"),
 ("on-holds",SY,"            if pending and not _holds(lambda: _iface_in(name, srv.iface)):","            if False:"),
 ("on-recreate",SY,"        if cur is not None and cur.port and bound and cur.port not in bound and \\","        if False and cur.port not in bound and \\"),
 ("on-gate-old",SY,"                gate_open(ports=[old_port], always=True)    # ворота выключенного на прежнем порту: там больше никого\n","                pass\n"),
 ("on-host-up",SY,"            up = t.stays_up(secs=5)\n","            up = True\n"),
 ("on-host-back",SY,"    t.write_file(t.conf_path, cur.with_interface(last).render())\n    if cur.port","    if cur.port"),
 ("on-host-ufw",SY,"            open_firewall_udp(t, cur.port)      # только после удачного запуска (Л10.06)\n","            pass\n"),
 ("host-port-now",SY,"        return not got.isdigit() or int(got) == want","        return True"),
 ("lost-rules",SY,"    def restart(self) -> None:\n        self._lost_rules()\n        unit = self.unit","    def restart(self) -> None:\n        unit = self.unit"),
 ("unit-off-link",SY,"    if up():\n        native([\"ip\", \"link\", \"del\", iface], check=False, timeout=10)\n    _drop_rules(native, rules)\n    if hung:","    _drop_rules(native, rules)\n    if hung:"),
 ("unit-ready-stop",SY,"    if state == \"deactivating\":\n        raise SysError(Msg(\"sys.unit_stopping\", unit=unit))\n",""),
 ("down-wait",SY,"    if live and now - _fallen[\"since\"] < AWG_FALL_SECS:","    if False:"),
 ("down-every",SY,"(_fallen[\"tried\"] is None or now - _fallen[\"tried\"] >= AWG_START_EVERY)","True"),
 ("down-app-no",SY,"    if name in _app_saved() or pol == \"no\" and not own:\n        return False\n",""),
 ("gone-installer",SY,"    if selfupdate.installer_running() or _mode_move_marked() and not moved:\n        return None\n    name = config.AWG_CONTAINER","    name = config.AWG_CONTAINER"),
 ("rec-extra-net",SY,"        for net, ep in extra_networks(info).items():\n            docker_api(\"POST\", f\"/networks/{q(net)}/connect\", body={\"Container\": made, \"EndpointConfig\": ep})\n",""),
 ("rec-vols",SY,"            vols.append(f\"{m['Name']}:{m['Destination']}\")\n","            pass\n"),
 ("rec-gwprio",SY,"        out[\"GwPriority\"] = ep[\"GwPriority\"]\n","        pass\n"),
 ("rec-mark-none",SY,"        _port_mark(None)\n        raise SysError(f\"new port","        raise SysError(f\"new port"),
 ("rec-old-image",SY,"        _quiet(\"DELETE\", f\"/images/{q(prev)}\", timeout=40)","        pass"),
 ("rec-hold",SY,"            time.sleep(RESTART_HOLD)\n            return _iface_in(name, iface)\n    return False","            return True\n    return False"),
 ("files-both",SY,"            for tmp, hp in tmps:\n                os.replace(tmp, hp)\n        except","                os.replace(tmp, hp)\n        except"),
 ("files-fsync",SY,"                    os.fsync(f.fileno())    # конфиг сервера с клиентами","                    pass    # конфиг сервера с клиентами"),
 ("net-back",SY,"        docker_api(\"POST\", f\"/networks/{urllib.parse.quote(net)}/connect\", body={\"Container\": info[\"Id\"]})\n        log","        log"),
 # --- вкладка «Сервер»
 ("js-only-typed",JS,"    if (typed(\"#s-mtu\")) f.client_mtu","    if (true) f.client_mtu"),
 ("js-port-empty",JS,"  const port = pe && !pe.disabled ? +pt : V.port;","  const port = pe && !pe.disabled && pt ? +pt : V.port;"),
 ("js-lock",JS,"  if (el) el.inert = on;","  if (el) el.inert = false;"),
 ("js-app-made",JS,"  if (appMade) out.push(","  if (false) out.push("),
 ("js-restart-warn",JS,"    else if (!SRV.hand) out.push(","    else if (false) out.push("),
 ("js-need-params",JS,"  show(\"w-params\", c.serverSide);","  show(\"w-params\", false);"),
 ("js-need-mtu",JS,"  show(\"w-mtu\", orig(\"#s-mtu\") !== null &&","  show(\"w-mtu\", false &&"),
 ("js-wait",JS,"  srvWaitTill = Date.now() + SRV_WAIT * 1000;\n","  srvWaitTill = 0;\n"),
 # --- start.sh (выполняют тесты с подделками)
 ("sh-wg-noguard",SH,"  closed \"$IFACE\" || CLOSED_FAILED=1\n  GUARDED=1\nelse","  GUARDED=1\nelse"),
 ("sh-wg-nonft",SH,"  if [ \"${CLOSED_FAILED:-0}\" = 1 ]; then","  if false; then"),
 ("sh-guarded-nat",SH,"[ \"${GUARDED:-0}\" = 1 ] && exec tail -f /dev/null\n",""),
]
FIRST = "awgoff awgoff2 wg wg2 wg3 wg3c ch7 ch7b ch8 ch2 p1 p4 s32g sh3b yu1 f f2 kh router v1161 newinstall oneimage backup v126_l v126_l2 v126_l3 v126_t v126_u core cps checks v123 v125 ts2 ch5b ch6 shch3 v120b v121d v121e rules".split()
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

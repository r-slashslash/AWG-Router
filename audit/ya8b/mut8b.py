"""Держит ли тест: по одной поломке на защиту части 8б (программы панели). python3 -I mut8b.py <код> <потоков> <файл итога> [--all] [--shard=k/n] [имена]"""
import collections, concurrent.futures as cf, os, shutil, subprocess, sys, tempfile
CODE, J, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SHARD = next((tuple(map(int, a[8:].split("/"))) for a in sys.argv if a.startswith("--shard=")), (0, 1)); REST = [a for a in sys.argv[4:] if a != "--all" and not a.startswith("--shard=")]; ALL = "--all" in sys.argv; ONLY = set(REST)
S,LV,UN,LK,MH,IS,KM,SU,UP,MN,CF,HL,ES,AS,SJ="app/system.py","app/leave.py","app/uninstall.py","app/linkup.py","app/movehost.py","app/initserver.py","app/kernelmod.py","app/selfupdate.py","app/updates.py","app/main.py","app/config.py","app/health.py","app/engine/server.py","app/api/server.py","app/static/js/system.js"
M=[
 ("КОНТРОЛЬ",S,'UNIT_STOP_SECS = 10 ','UNIT_STOP_SECS  = 10 '),
 # --- leave
 ("lv-running",LV,'    if (info.get("State") or {}).get("Running"):\n        try:\n            return system._container_target(name)','    if False:\n        try:\n            return system._container_target(name)'),
 ("lv-gate",LV,'    system.gate_close(system._udp_ports(info))          # без срока (Х1-07): панель остановлена, снимет dismantle\n',''),
 ("lv-exited",LV,'                if st in ("exited", "dead") or time.monotonic() >= end:','                if time.monotonic() >= end:'),
 ("lv-stop-back",LV,'            system.docker_api("POST", f"/containers/{q}/stop?t=3", timeout=30)   # как был: остановленным\n','            pass\n'),
 ("lv-gate-open",LV,'        system.gate_open(always=True)\n        return None','        return None'),
 ("lv-hup",LV,'    signal.signal(signal.SIGHUP, signal.SIG_IGN)\n',''),
 ("lv-start-rc",LV,'return 0 if start_input(a.start) is not None else 3','return 0 if start_input(a.start) is not None else 0'),
 ("lv-wgh-rc",LV,'can\'t be removed: {_say(e)}. Nothing was rolled back")\n            return 1','can\'t be removed: {_say(e)}. Nothing was rolled back")'),
 ("lv-off-host",LV,'    if not a.free and system.awg_off_load().get("mode") == "host":','    if False:'),
 ("lv-setting",LV,'        for line in system.awg_on_left():\n            print(line)\n        _awg_setting_on()\n','        for line in system.awg_on_left():\n            print(line)\n'),
 ("lv-dns",LV,'        dns_moved()\n        rev_drop()\n','        rev_drop()\n'),
 ("lv-rev",LV,'        dns_moved()\n        rev_drop()\n','        dns_moved()\n'),
 ("lv-inaddr",LV,'        for line in inaddr.drop():\n            print(line[:1].upper() + line[1:])\n        if config','        if config'),
 ("lv-sox",LV,'                sox.leave_host(system.HostTarget(config.AWG_IFACE or "awg0"))\n','                pass\n'),
 ("lv-cable",LV,'            for line in socksbox.host_down():\n                print(line[:1].upper() + line[1:])\n',''),
 ("lv-inputs-rc",LV,'                print(f"{what} can\'t be removed: {_say(e)}. Nothing was rolled back")\n                return 1','                print(f"{what} can\'t be removed: {_say(e)}. Nothing was rolled back")'),
 ("lv-host-name",LV,'    name = None if config.AWG_MODE == "host" and not a.free else system.find_amnezia_any()','    name = system.find_amnezia_any()'),
 ("lv-off-policy",LV,'        system.awg_policy_back()\n        print(f"AmneziaWG container {name} was off','        print(f"AmneziaWG container {name} was off'),
 ("lv-off-pending",LV,'        line = system.awg_off_pending_back()\n','        line = None\n'),
 ("lv-app-stop",LV,'                          "command again")\n                    return 1','                          "command again")'),
 ("lv-restore",LV,'        if st["settings"].get("on_stop") != "restore":\n            if srv','        if True:\n            if srv'),
 ("lv-closed",LV,'                hold = (closed_ruleset("awg0"), v6_ruleset("awg0"))','                hold = None'),
 ("lv-names",LV,'                    eng.clients = eng.srv.list_clients(srv, names=False)','                    raise'),
 ("lv-strict",LV,'strict=not a.free)','strict=False)'),
 ("lv-off-drop",LV,'    if off.get("mode") == "container":\n        system.awg_off_drop()\n        _awg_setting_on()','    if off.get("mode") == "container":\n        system.awg_off_drop()'),
 ("lv-free-app",LV,'        for line in system.start_app_left():\n            print(line)\n    return 0','        pass\n    return 0'),
 ("lh-first",LV,'            stopped, left = system.unit_off(t.native, unit, iface, system._host_conf(t), quick="awg-quick"), False','            stopped, left = True, False'),
 ("lh-rc",LV,'                  f"systemctl disable --now {unit}")\n            rc = 1','                  f"systemctl disable --now {unit}")'),
 ("lh-nets",LV,'    t.awg_net, t.wg_net, t.socks_net = None if t.exists else _aside_net(t), known(wginput.subnet), known(socksbox.subnet)\n',''),
 ("lh-aside-new",LV,'.split("-", 1)[-1], reverse=True):','.split("-", 1)[-1]):'),
 ("lh-clean",LV,'        routernet.clean_input(t)            # туннели выходов и ip rule, которые свежий Engine не знает\n',''),
 ("lh-hold",LV,'            os.unlink(t.host_path(os.path.join(config.HOST_AWG_DIR, name.format(iface=iface))))','            pass'),
 ("lh-off",LV,'    if system.awg_off_load().get("mode") == "host":\n        system.awg_off_drop()               # выключатель','    if False:\n        system.awg_off_drop()               # выключатель'),
 # --- uninstall
 ("un-hup",UN,'    signal.signal(signal.SIGHUP, signal.SIG_IGN)     # обрыв SSH не обрывает снятие на полпути (проверка Ф, Ф2-04)\n',''),
 ("un-web",UN,'        webfront.remove()        # свой файл','        pass        # свой файл'),
 ("un-addrs",UN,'        gone = eng.remove_own_addrs()  ','        gone = []  '),
 ("un-auto",UN,'and (routernet.present() or system.find_amnezia_any())):','and routernet.present()):'),
 ("un-drop-stop",UN,'restart=not dropping(), stop=dropping()):','restart=True, stop=False):'),
 ("un-dnsnote",UN,'        if name:\n            dns_note(eng.store.snapshot(), conf)\n',''),
 ("un-appleft",UN,'        for line in system.start_app_left():\n            print(line)\n',''),
 ("un-awgleft",UN,'        for line in awg_left():\n            print(line)\n        if srv','        if srv'),
 ("un-inaddr",UN,'    for line in inaddr.drop():              # свои порты','    for line in []:              # свои порты'),
 ("un-socks",UN,'        for line in socksbox.remove(host=True):\n            print(sentence(line))\n','        pass\n'),
 ("un-wgh",UN,'        for line in wginput.remove_host():\n            print(sentence(line))\n','        pass\n'),
 ("un-noserver",UN,'            eng.teardown()\n            routernet.clean_input(eng.target)\n            rev_drop(eng)\n','            rev_drop(eng)\n'),
 ("un-first",UN,'        stop_host_server(eng.target)        # Н21: сервер — раньше правил панели\n','        pass\n'),
 ("un-tunnels",UN,'        routernet.drop_tunnels(eng.target)\n','        pass\n'),
 ("un-rev",UN,'    rev_drop(eng)\n    print(f"Routing rules removed from {eng.target.name}")','    print(f"Routing rules removed from {eng.target.name}")'),
 ("un-dnsflush",UN,'        routernet.flush_dns(t, [system._client_net(t)])\n',''),
 ("un-mark",UN,'        t.write_file(os.path.join(os.path.dirname(t.conf_path), STOP_MARK), "", 0o600)\n','        pass\n'),
 ("un-left-drop",UN,'    if not dropping():\n        return system.awg_on_left()\n    system.awg_off_drop()','    return system.awg_on_left()\n    system.awg_off_drop()'),
 ("un-note-off",UN,'if dropping() or not (st.get("settings") or {}).get("panel_dns"):','if dropping():'),
 # --- linkup
 ("lk-hup",LK,'    signal.signal(signal.SIGHUP, signal.SIG_IGN)     # обрыв SSH не обрывает шаг на полпути (проверка Ф, Ф2-04)\n',''),
 ("lk-c2c",LK,'.get("client_to_client", True) is True)','.get("client_to_client", True))'),
 ("lk-c2c-new",LK,'    except (OSError, ValueError, AttributeError):\n        return False\n\n\ndef _panel_dns','    except (OSError, ValueError, AttributeError):\n        return True\n\n\ndef _panel_dns'),
 ("lk-dns",LK,'    dns_to = lay["router"] if _panel_dns() else None','    dns_to = None'),
 ("lk-busy-wg",LK,'busy=[n for n in (sub, system._wg_subnet()) if n]','busy=[n for n in (sub,) if n]'),
 ("lk-refresh",LK,'    if a.refresh and routernet.router_refresh():','    if False and routernet.router_refresh():'),
 ("lk-veth",LK,'    if a.input and lay.get("driver") != "veth":','    if a.input:'),
 ("lk-nosub",LK,'            print("no client subnet in awg0.conf: the guard stays closed until the panel")\n            return 1','            print("no client subnet in awg0.conf: the guard stays closed until the panel")\n            return 0'),
 ("lk-fsync",LK,'            os.fsync(f.fileno())\n        os.replace(path + ".tmp", path)','        os.replace(path + ".tmp", path)'),
 # --- movehost
 ("mh-key",MH,'    if not awgconf.KEY_RE.match(sc.get("PrivateKey") or "") or not sc.network:','    if False:'),
 ("mh-port",MH,'    if not (port.isdigit() and 1 <= int(port) <= 65535):','    if not port.isdigit():'),
 ("mh-first",MH,'key=lambda p: (not p.endswith("/awg0.conf"), p))\n    if not confs:\n        raise MoveError','key=lambda p: p)\n    if not confs:\n        raise MoveError'),
 ("mh-there",MH,'    if not own and host_target().exists:','    if False:'),
 ("mh-there2",MH,'    if t.exists:\n        raise MoveError(f"{config.HOST_AWG_DIR}/{IFACE}.conf already exists on the host")\n    last','    last'),
 ("mh-hooks",MH,'    awgserver.safe_hooks(sc, True)           # NAT панели','    pass           # NAT панели'),
 ("mh-hold",MH,'    write_hold(t)\n    if off:','    if off:'),
 ("mh-off",MH,'    if off:\n        # выключен: служба стоит','    if False:\n        # выключен: служба стоит'),
 ("mh-off-last",MH,'            awgserver.safe_hooks(last, True)\n            rec["last"] = last.render()\n','            pass\n'),
 ("mh-wait",MH,'        if t.is_up():\n            break\n        time.sleep(1)\n    else:','        break\n    else:'),
 ("mh-ufw",MH,'    system.open_firewall_udp(t, port)\n    return','    return'),
 ("mh-restore",MH,'        if st["settings"].get("on_stop") == "restore":','        if False:'),
 ("mh-closed",MH,'        text, how = closed_ruleset(IFACE), "closed"','        return "closed"'),
 ("mh-v6",MH,'    t.write_file(path6, v6_ruleset(IFACE), 0o600)\n',''),
 ("mh-own-hooks",MH,'    awgserver.safe_hooks(sc, False)\n','    pass\n'),
 ("mh-saveconf",MH,'        sc.iface = [(k, v) for k, v in sc.iface if k != "SaveConfig"]','        pass'),
 ("mh-psk",MH,'"wireguard_server_public_key.key", "wireguard_psk.key")','"wireguard_server_public_key.key")'),
 ("mh-new",MH,'    return f"port={last.port if new else sc.port} clients={len(sc.peers)}{new}"','    return f"port={sc.port} clients={len(sc.peers)}"'),
 ("mh-undo-conf",MH,'            os.replace(hp, f"{hp}.failed-{stamp}")','            pass'),
 ("mh-undo-mark",MH,'    if r.returncode == 0 and nftgen.HOLD_MARK in (r.stdout or ""):','    if r.returncode == 0:'),
 ("mh-undo-hold",MH,'            os.unlink(t.host_path(os.path.join(config.HOST_AWG_DIR, n.format(iface=IFACE))))','            pass'),
 ("mh-say",MH,'    if own_hooks(src):\n        print("own hooks")','    pass'),
 # --- initserver
 ("is-exists",IS,'        print(f"exists: {conf}", file=sys.stderr)\n        return 0\n','        pass\n'),
 ("is-port",IS,'    if not 1 <= a.port <= 65535:','    if False:'),
 ("is-busy",IS,'    net = a.subnet or wginput.pick_subnet(None, a.busy)','    net = a.subnet or wginput.pick_subnet(None, [])'),
 ("is-mode",IS,'def write(path: str, text: str, mode: int = 0o600)','def write(path: str, text: str, mode: int = 0o644)'),
 # --- kernelmod
 ("km-virt",KM,'    if virt and virt != "none":','    if False:'),
 ("km-arch",KM,'    elif arch not in ("x86_64", "aarch64"):','    elif False:'),
 ("km-os",KM,'(os_id == "ubuntu" and major >= 22)','(os_id == "ubuntu" and major >= 20)'),
 ("km-stale",KM,'        state = "running" if time.time() - s["started"] < STALE else "failed"','        state = "running"'),
 ("km-why",KM,'            elif m := WHY_OLD.match(ln):','            elif m := re.match(r"why=old ((.*))", ln):'),
 ("km-why-hide",KM,'SERVICE = re.compile(r"^(?:exit=\\d+|why=.*)\\Z")','SERVICE = re.compile(r"^(?:exit=\\d+)\\Z")'),
 ("km-running",KM,'    if status()["state"] == "running":\n        raise KernelError(Msg("eng.inst_running"))\n','    pass\n'),
 ("km-unit",KM,'    if selfupdate._host(["systemctl", "is-active", "--quiet", UNIT]).returncode == 0:\n        raise KernelError(Msg("eng.inst_running"))\n','    pass\n'),
 ("km-failstart",KM,'        update(job=None)\n        raise','        raise'),
 ("km-yes",KM,'AWGR_YES=y AWGR_WHY=1 bash','AWGR_WHY=1 bash'),
 ("km-blocktext",KM,'blacklist amneziawg\\ninstall amneziawg /bin/false\\n','blacklist amneziawg\\n'),
 ("km-load",KM,'        os.remove(webfront.host_path(MODLOAD))','        pass'),
 ("km-rmmod-err",KM,'        return (p.stderr or p.stdout or "rmmod").strip()[:200]','        return None'),
 ("km-atomic",KM,'        with open(tmp, "w") as f:\n            json.dump(d, f)\n        os.replace(tmp, STATE)','        with open(STATE, "w") as f:\n            json.dump(d, f)'),
 # --- selfupdate
 ("su-dirre",SU,'    if not d or not DIR_RE.match(d) or ".." in d:','    if not d:'),
 ("su-dotdot",SU,' or ".." in d:',':'),
 ("su-remember",SU,'    if _dir:\n        return _dir\n',''),
 ("su-mount",SU,'                d = os.path.dirname(m["Source"].rstrip("/"))','                pass'),
 ("su-pw",SU,' or "Password:" in ln:',':'),
 ("su-exit-tail",SU,'    for ln in reversed(log_lines(5)):','    for ln in reversed(log_lines(1)):'),
 ("su-stale",SU,'        state = "running" if time.time() - s["started"] < STALE else "failed"','        state = "running"'),
 ("su-uptime",SU,'    if not (age < STALE and (up is None or age < up)):','    if not (age < STALE):'),
 ("su-alive",SU,'    return _installer_alive() is not False','    return True'),
 ("su-alive-bash",SU,'        return os.path.basename(os.readlink(f"/proc/{pid}/exe")) == "bash"','        return bool(os.readlink(f"/proc/{pid}/exe"))'),
 ("su-cli",SU,'    if st["state"] != "running" and installer_running():','    if False:'),
 ("su-running",SU,'    if status()["state"] == "running":\n        raise UpdateError(Msg("err.update_running"))\n','    pass\n'),
 ("su-unit",SU,'    if _host(["systemctl", "is-active", "--quiet", UNIT]).returncode == 0:\n        raise UpdateError(Msg("err.update_running"))\n','    pass\n'),
 ("su-from",SU,'    pre = f"AWGR_FROM={shlex.quote(src)} " if _ipv4(src) else ""','    pre = ""'),
 ("su-from-ipv4",SU,'if _ipv4(src) else ""','if src else ""'),
 ("su-failstart",SU,'        _write_state({})\n        raise','        raise'),
 # --- updates
 ("up-api",UP,'            return api_release_version()\n','            return branch_version()\n'),
 ("up-404",UP,'        if e.code == 404:\n            raise NoRelease() from None\n        raise','        raise NoRelease() from None'),
 ("up-tag",UP,'(r"/releases/tag/v?(\\d+(?:\\.\\d+)+)/?\\Z", final)','(r"/releases/tag/v?(\\d+(?:\\.\\d+)+)", final)'),
 ("up-tagname",UP,'re.fullmatch(r"v?(\\d+(?:\\.\\d+)+)"','re.match(r"v?(\\d+(?:\\.\\d+)+)"'),
 ("up-newer",UP,'parse(self.latest) > parse(VERSION)','parse(self.latest) != parse(VERSION)'),
 ("up-once",UP,'self._announced != self.latest and self.on_new','self.on_new'),
 ("up-err",UP,'            self.latest = latest_version()\n            self.error = None','            self.latest = latest_version()'),
 # --- main, config, health
 ("mn-status",MN,'        os.remove(os.path.join(config.DATA_DIR, "status.json"))','        pass'),
 ("mn-term",MN,'    signal.signal(signal.SIGTERM, stop)\n',''),
 ("mn-shutdown",MN,'        engine.shutdown()\n        log.info("Stopped")','        log.info("Stopped")'),
 ("cf-exit",CF,'if EXIT_ENGINE not in ("auto", "go", "kernel"):\n    EXIT_ENGINE = "auto"\n',''),
 ("cf-user",CF,'    SSH_USER = "root"\n','    pass\n'),
 ("cf-base",CF,'if PANEL_BASE_PATH == "/":\n    PANEL_BASE_PATH = ""\n',''),
 ("hl-rc",HL,'    sys.exit(1)','    sys.exit(0)'),
 # --- system: Docker, файлы
 ("s-sock",S,'([config.DOCKER_SOCK_HOST] if self._path == config.DOCKER_SOCK_MOUNT else [])','[]'),
 ("s-sock-late",S,'                break                   # не ответил за срок','                continue                   # не ответил за срок'),
 ("s-dockerid",S,'return _DOCKER_ID.sub("…", f"Docker API','return str(f"Docker API'),
 ("s-netback",S,'    if method == "POST" and path.endswith("/start"):\n        _net_back(path[:-len("/start")])\n',''),
 ("s-netback-run",S,'        if (info.get("State") or {}).get("Running") or not hc.get("PortBindings")','        if not hc.get("PortBindings")'),
 ("s-dns-stopped",S,'docker_get("/containers/json?all=1") or []:\n        if any(','docker_get("/containers/json") or []:\n        if any('),
 ("s-files-both",S,'            for tmp, hp in tmps:\n                os.replace(tmp, hp)','                os.replace(tmp, hp)'),
 ("s-files-clean",S,'                with contextlib.suppress(OSError):\n                    os.unlink(tmp)\n            raise','                pass\n            raise'),
 ("s-files-fsync",S,'                    os.fsync(f.fileno())    # конфиг','                    pass    # конфиг'),
 ("s-own-gone",S,'            if start is None and self.gone():\n                return False                       # упал','            if False:\n                return False                       # упал'),
 ("s-docker-late",S,'        except SysError:\n            gate_open(ports=ports)          # только свои','        except (SysError, OSError):\n            gate_open(ports=ports)          # только свои'),
 ("s-stop-ask",S,'        self.sets_own_rules()                            # запомнить, пока работает: start() — уже без него\n',''),
 ("s-listen",S,'        return not got.isdigit() or int(got) == want','        return True'),
 ("s-lostrules",S,'        if not self.is_up():\n            sc = _host_conf(self)','        if False:\n            sc = _host_conf(self)'),
 ("s-starting",S,'            == "activating"','            == "active"'),
 # --- unit_off
 ("s-uo-link",S,'        native(["rm", "-f", f"/etc/systemd/system/multi-user.target.wants/{unit}.service"], check=False, timeout=10)','        pass'),
 ("s-uo-rules",S,'        native(["ip", "link", "del", iface], check=False, timeout=10)\n    _drop_rules(native, rules)\n    if hung:','        native(["ip", "link", "del", iface], check=False, timeout=10)\n    if hung:'),
 ("s-uo-kill",S,'        native(["systemctl", "kill", "--signal=SIGKILL", unit], check=False, timeout=10)','        pass'),
 ("s-uo-stays",S,'    if up():\n        raise SysError(Msg("sys.unit_stays", unit=unit))','    pass'),
 ("s-uo-deact",S,'timeout=10).stdout or "").strip() != "deactivating":\n            _drop_rules','timeout=10).stdout or "").strip():\n            _drop_rules'),
 ("s-ur-deact",S,'    if state == "deactivating":\n        raise SysError(Msg("sys.unit_stopping", unit=unit))\n',''),
 ("s-ur-link",S,'            log.warning("%s: %s is up without it — removed before the start", unit, iface)\n            native(["ip", "link", "del", iface], check=False, timeout=10)','            pass'),
 # --- лежит, остановлен, нет
 ("s-hand-exited",S,'or st.get("Status") != "exited":\n        return None\n    return name','or False:\n        return None\n    return name'),
 ("s-down-inst",S,' or selfupdate.installer_running() or _mode_move_marked():\n        return None\n    now',':\n        return None\n    now'),
 ("s-down-live",S,'    if live and now - _fallen["since"] < AWG_FALL_SECS:','    if False:'),
 ("s-down-every",S,'or now - _fallen["tried"] >= AWG_START_EVERY):','or True):'),
 ("s-again-no",S,'    if name in _app_saved() or pol == "no" and not own:','    if name in _app_saved():'),
 ("s-again-ready",S,'    if ready is not None:\n        ready()\n    ports = [] if own else _udp_ports(info)','    ports = [] if own else _udp_ports(info)'),
 ("s-again-gate",S,'    gate_close(ports)\n    try:\n        docker_api("POST", f"/containers/{urllib.parse.quote(name)}/start", timeout=40)\n    except (SysError, OSError) as e:\n        if "HTTP 304"','    try:\n        docker_api("POST", f"/containers/{urllib.parse.quote(name)}/start", timeout=40)\n    except (SysError, OSError) as e:\n        if "HTTP 304"'),
 ("s-gone-inst",S,'    if selfupdate.installer_running() or _mode_move_marked() and not moved:\n        return None','    if False:\n        return None'),
 ("s-gone-aside",S,'n.startswith("amnezia-awg") and (n == mark or not _ASIDE.fullmatch(n)):','n.startswith("amnezia-awg"):'),
 ("s-owndir-app",S,'    if _app_saved() or rec.get("mode") == "container" and not rec.get("own"):','    if False:'),
 # --- выключатель
 ("s-off-fsync",S,'        json.dump(rec, f)\n        f.flush()\n        os.fsync(f.fileno())\n    os.replace(tmp, AWG_OFF)','        json.dump(rec, f)\n    os.replace(tmp, AWG_OFF)'),
 ("s-off-last-once",S,'    if "last" not in rec:\n        rec["last"] = conf','    if True:\n        rec["last"] = conf'),
 ("s-pend-fits",S,'        stays = cur is not None and not cur.fits(last) ','        stays = False '),
 ("s-polback-own",S,'or not rec.get("name") or not rec.get("own"):\n        return rec','or not rec.get("name"):\n        return rec'),
 ("s-onleft-drop",S,'        return done\n    awg_off_drop()\n    return done','        return done\n    return done'),
 # --- пересоздание с портом
 ("s-rec-hostname",S,'        cfg.pop("Hostname", None)','        pass'),
 ("s-rec-vols",S,'            vols.append(f"{m[\'Name\']}:{m[\'Destination\']}")','            pass'),
 ("s-rec-alias",S,'    aliases = [a for a in (ep.get("Aliases") or []) if a != short]','    aliases = list(ep.get("Aliases") or [])'),
 ("s-rec-gw",S,'        out["GwPriority"] = ep["GwPriority"]','        pass'),
 ("s-rec-extra",S,'        for net, ep in extra_networks(info).items():\n            docker_api("POST", f"/networks/{q(net)}/connect", body={"Container": made, "EndpointConfig": ep})\n',''),
 ("s-rec-markerr",S,'        raise SysError(Msg("srv.port_mark", error=err[:200]))','        pass'),
 ("s-rec-gate",S,'        if gate:\n            gate_close(_udp_ports(docker_get(f"/containers/{q(name)}/json") or {}))\n',''),
 ("s-rec-gateback",S,'        if gate:\n            gate_close(_udp_ports(info))\n        _quiet("POST", f"/containers/{q(name)}/restart?t=3"','        _quiet("POST", f"/containers/{q(name)}/restart?t=3"'),
 ("s-rec-polback",S,'        _quiet("POST", f"/containers/{q(name)}/update", body={"RestartPolicy": policy})\n',''),
 ("s-rec-img",S,'        _quiet("DELETE", f"/images/{q(prev)}", timeout=40)   # образ','        pass   # образ'),
 ("s-rec-hold",S,'            time.sleep(RESTART_HOLD)\n            return _iface_in(name, iface)\n    return False','            return True\n    return False'),
 ("s-mark-inst",S,'    if selfupdate.installer_running():\n        return                        # установщик сам','    if False:\n        return                        # установщик сам'),
 ("s-mark-id",S,'    if mark.get("id"):\n        return info.get("Id") == mark["id"]\n',''),
 ("s-undo-pol",S,'        docker_api("POST", f"/containers/{q(name)}/update", body={"RestartPolicy": pol})\n    except (SysError, OSError) as e:\n        log.warning("container %s: an interrupted port change','    except (SysError, OSError) as e:\n        log.warning("container %s: an interrupted port change'),
 # --- возврат оборванного
 ("s-rr-inst",S,'    if selfupdate.installer_running():\n        return None                                  # установщик сам','    if False:\n        return None                                  # установщик сам'),
 ("s-rr-host",S,'    if moving and moving not in names and _served_by_host():\n        return None\n',''),
 ("s-rr-old",S,'("-prev-" in n or "-app-" in n or n == mark.get("old"))','("-prev-" in n or "-app-" in n or "-old-" in n)'),
 ("s-rr-after",S,'        if st.get("Running") or time.time() - _docker_time(st.get("FinishedAt")) < RECOVER_AFTER:','        if st.get("Running"):'),
 ("s-rr-hand",S,'        if old == name and ((info.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") != "no":\n            return None ','        if False:\n            return None '),
 ("s-rr-conf",S,'        if by_mark and isinstance(mark.get("conf"), str) and mark.get("dir") and mark.get("iface"):','        if False:'),
 ("s-rr-undo",S,'        if moving and old != name:\n            _host_move_undo()\n',''),
 ("s-rr-gate",S,'        _gate_app(name, info)\n        docker_api("POST", f"/containers/{q(name)}/start", timeout=40)\n    except (SysError, OSError) as e:\n        log.warning("container %s left off','        docker_api("POST", f"/containers/{q(name)}/start", timeout=40)\n    except (SysError, OSError) as e:\n        log.warning("container %s left off'),
 ("s-sc-own",S,'        if own_only and not _own_mount(info):\n            return None\n',''),
 ("s-served-unknown",S,'        log.warning("is the AmneziaWG server on the host in service: %s", e)\n        return True','        log.warning("is the AmneziaWG server on the host in service: %s", e)\n        return False'),
 # --- контейнер приложения
 ("s-app-first",S,'    _app_save(saved)                                  # сначала запомнить: иначе вернуть было бы нечего\n    docker_api("POST", f"/containers/{q(name)}/update", body={"RestartPolicy": {"Name": "no"}})\n','    docker_api("POST", f"/containers/{q(name)}/update", body={"RestartPolicy": {"Name": "no"}})\n    _app_save(saved)\n'),
 ("s-app-retry",S,'"MaximumRetryCount": int(c)} if c else {})}})\n            saved.pop(name)','"MaximumRetryCount": 0} if c else {})}})\n            saved.pop(name)'),
 ("s-app-hand",S,'or st.get("Status") != "exited" or _stopped_by_hand(info):\n                continue\n        except','or st.get("Status") != "exited":\n                continue\n        except'),
 ("s-app-every",S,'        if time.time() - _app_kicked.get(name, 0.0) < APP_KICK_EVERY:\n            continue\n',''),
 ("s-app-ready",S,'            ready()                     # без маршрутизатора','            pass                     # без маршрутизатора'),
 ("s-app-gate",S,'            gate_close(ports)\n            docker_api("POST", f"/containers/{q(name)}/start", timeout=40)\n        except (SysError, OSError) as e:\n            log.warning("container %s: could not start it: %s", name, e)\n            if','            docker_api("POST", f"/containers/{q(name)}/start", timeout=40)\n        except (SysError, OSError) as e:\n            log.warning("container %s: could not start it: %s", name, e)\n            if'),
 ("s-app-gateopen",S,'            if isinstance(e, SysError):\n                gate_open(ports=ports)  # не запустился','            if True:\n                gate_open(ports=ports)  # не запустился'),
 ("s-left-hand",S,'or st.get("Status") != "exited" or _stopped_by_hand(info):\n                continue\n            docker_api','or st.get("Status") != "exited":\n                continue\n            docker_api'),
 ("s-hand-run",S,'and d["docker"] == _docker_run()','and True'),
 ("s-hand-start",S,'    hand = any(int(ev.get("timeNano") or 0) > start for ev in evs)','    hand = bool(evs)'),
 ("s-hand-save",S,'    if hand:\n        _hand_save(rec)\n',''),
 ("s-forget-pol",S,'        if info and cur == "no":\n            n, _, c = pol.partition(":")','        if False:\n            n, _, c = pol.partition(":")'),
 ("s-forget-fail",S,'        return                                      # запись остаётся','        pass                                      # запись остаётся'),
 ("s-lock",S,'                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n                got = True','                got = True'),
 # --- поиск цели, новый сервер на хосте
 ("s-find-old",S,'if n.startswith("amnezia-awg") and "-old-" not in n), None)','if n.startswith("amnezia-awg")), None)'),
 ("s-disc-close",S,'                routernet.close_input(srv)  # вход работает','                pass  # вход работает'),
 ("s-disc-silent",S,'        docker_get("/containers/json?all=1")        # Docker молчит — ошибка связи сразу, а не «контейнера нет» через 40 с\n','        pass\n'),
 ("s-rt-sha",S,'        if _sha_file(src) != _sha_file(dst):','        if not os.path.exists(dst):'),
 ("s-rt-reload",S,'        t.native(["systemctl", "daemon-reload"], check=False)\n        changed = True','        changed = True'),
 ("s-init-off",S,'    if not start:\n        awg_off_save({"mode": "host", "unit": t.unit, "at": time.time()})\n    install_host_runtime(t)','    install_host_runtime(t)'),
 ("s-init-made",S,'    if rec[:1] == ["made"]:\n        return 0\n',''),
 ("s-init-want",S,'    return 0 if rec[:1] == ["want"] and rec[1:] != [str(port)] else port','    return port'),
 ("s-init-unread",S,'        log.warning("init-server: %s", e)\n        return 0\n    if rec','        rec = []\n    if rec'),
 ("s-ufw-mark",S,'["ufw", "allow", f"{port}/udp", "comment", UFW_MARK]','["ufw", "allow", f"{port}/udp"]'),
 ("s-ufw-active",S,'    if p.returncode == 0 and "Status: active" in p.stdout:','    if True:'),
 ("s-keysstay",S,'if d and not going else ""','if d else ""'),
 # --- движок в панели
 ("es-stopawg",ES,'                    self._stop_awg()                       # туннели выходов на модуле держат его\n                    system.server_of(t).stop()','                    system.server_of(t).stop()'),
 ("es-finally",ES,'                    finally:\n                        if not off:\n                            system.server_of(t).start()','                    if not off:\n                        system.server_of(t).start()'),
 ("es-off",ES,'                        if not off:\n                            system.server_of(t).start()','                        if True:\n                            system.server_of(t).start()'),
 ("es-choice",ES,'                kernelmod.update(choice="go", seen=None, lost=None, disabled=None)','                kernelmod.update(seen=None, lost=None, disabled=None)'),
 ("es-lost",ES,'        if ks.get("seen") and self.server_engine == "go":','        if False:'),
 ("es-disabled-back",ES,'                patch["disabled"] = None       # модуль поставили снова','                pass       # модуль поставили снова'),
 ("es-auto-inst",ES,'                if not got or selfupdate.installer_running():','                if not got:'),
 ("es-auto-unknown",ES,'                if start is None and t.gone():\n                    return ','                if False:\n                    return '),
 ("es-auto-restore",ES,'                    system.app_autostart_back()\n                elif','                    pass\n                elif'),
 ("as-none",AS,'    if not st["available"] and not config.DRY_RUN:\n        bad("err.update_none")\n',''),
 ("as-hide",AS,'        if notice and notice != "installing" and ks.get("hidden") == notice:','        if False:'),
 ("sj-done",SJ,'(u.state === "done" || (v.current && v.current === updatingTo))','(u.state === "done")'),
 ("sj-failed",SJ,'  if (u.state === "failed") { setUpdating(""); loadUpdateLog(); return false; }\n',''),
]
FIRST = "f2 ch3 ch3b ch4 ch4b p5 p6 ts2 awgoff awgoff2 away away2 kold env newinstall rm kh wg2 wg2b wg3 wg3c oneimage oneimage2 sh1 sh3b shch1 s31h s32g s42 socks3 socks4 ch7 ch7b ch8 ch2 vps installer".split()+"movehost v14 v120d v121 v121f v122 v123 v125_fix v126_l v126_l2 v126_t v126_u rules core".split()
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

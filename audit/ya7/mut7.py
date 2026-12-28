"""Держит ли тест: по одной поломке на защиту части 7 (вход SOCKS5). python3 -I mut7.py <код> <потоков> <файл итога> [--all] [--shard=k/n] [имена]"""
import collections, concurrent.futures as cf, os, shutil, subprocess, sys, tempfile
CODE, J, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SHARD = next((tuple(map(int, a[8:].split("/"))) for a in sys.argv if a.startswith("--shard=")), (0, 1)); REST = [a for a in sys.argv[4:] if a != "--all" and not a.startswith("--shard=")]; ALL = "--all" in sys.argv; ONLY = set(REST)
SI,SB,SS,ES,RN,US,CK,SY,AC,SJ,CJ,DJ,HJ,TB="app/socksinput.py","app/socksbox.py","app/socksstart.py","app/engine/server.py","app/routernet.py","app/users.py","app/checks.py","app/system.py","app/api/clients.py","app/static/js/server.js","app/static/js/clients.js","app/static/js/devices.js","app/static/share.js","app/tgbot.py"
M=[
 ('КОНТРОЛЬ',SI,'ACCEPT_PAUSE = 0.2  ','ACCEPT_PAUSE = 0.20 '),
 ('conf-version',SI,'if not isinstance(d, dict) or d.get("version") != VERSION:','if not isinstance(d, dict):'),
 ('conf-subnet6',SI,'            if self.subnet.version != 4:\n                raise ValueError("the users\' subnet must be IPv4")\n',''),
 ('conf-dns6',SI,'            if a.version != 4:\n                raise ValueError(f"DNS server {x}: IPv4 only")\n',''),
 ('conf-addr-out',SI,'if a.version != 4 or (self.subnet is not None and a not in self.subnet):','if a.version != 4:'),
 ('conf-addr-twice',SI,'                if str(a) in seen:\n                    raise ValueError(f"address {a} is taken by another user")\n',''),
 ('conf-hash',SI,'if len(h) != 64 or not HEX_RE.fullmatch(h) or not salt or len(salt) % 2 or not HEX_RE.fullmatch(salt):','if False:'),
 ('deny-subnet',SI,'        if self.subnet is not None and a in self.subnet:\n            return True\n',''),
 ('deny-loop',SI,'("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4")','("0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4")'),
 ('deny-zero',SI,'("0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4")','("127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4")'),
 ('local-cgn',SI,'"192.168.0.0/16", "100.64.0.0/10",\n','"192.168.0.0/16",\n'),
 ('local-ll6',SI,'"::1/128", "fc00::/7", "fe80::/10"','"::1/128", "fc00::/7"'),
 ('local-own',SI,'    if ip in own:\n        return True\n',''),
 ('peer-mapped',SI,'    if ip.startswith("::ffff:") and "." in ip:\n        return ip[7:]\n',''),
 ('peer-zone',SI,'    ip = ip.split("%", 1)[0]\n    if ip.startswith','    if ip.startswith'),
 ('salt-keep',SI,'            h = {"salt": p["salt"], "hash": p["hash"]}\n','            h = hash_password(pw)\n'),
 ('file-mode',SI,'os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)\n    with os.fdopen(fd, "w", encoding="utf-8") as f:\n        json.dump(cfg','os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)\n    with os.fdopen(fd, "w", encoding="utf-8") as f:\n        json.dump(cfg'),
 ('bnd-public',SI,'        if ipaddress.ip_address(p).version == v and not is_local(p):','        if not is_local(p):'),
 ('bnd-local-client',SI,'    if is_local(client, own) or not is_local(local):\n        return local','    if not is_local(local):\n        return local'),
 ('bnd-zero6',SI,'    return "::" if v == 6 else "0.0.0.0"','    return "0.0.0.0"'),
 ('lst-v6only',SI,'            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)\n','            pass\n'),
 ('lst-nov6',SI,'            if old:\n                return listen_sockets(port, "0.0.0.0", extra, have)\n',''),
 ('lst-spare-busy',SI,'            if p != port and not old:\n                continue\n',''),
 ('lst-reuse-udp',SI,'        if typ == socket.SOCK_STREAM:\n            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n','        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n'),
 ('set-same',SI,'            if key in self.ids:\n                keep[key] = self.ids[key]\n                sk.close()\n                continue\n',''),
 ('set-refuse',SI,'                if typ == socket.SOCK_STREAM and not sk.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):\n                    raise ValueError("a TCP socket that does not listen")\n',''),
 ('set-main',SI,'self.main = next((x for x in udp if x in tcp), udp[0] if udp else 0)','self.main = udp[-1] if udp else 0'),
 ('set-drop',SI,'        self._drop_places({*udp})\n',''),
 ('release-main',SI,'drop = {int(x) for x in ports} - {self.main}','drop = {int(x) for x in ports}'),
 ('dns-id',SI,'    if rid != qid or not flags & 0x8000:','    if not flags & 0x8000:'),
 ('dns-sock-id',SI,'                if len(r) >= 2 and struct.unpack("!H", r[:2])[0] == qid:\n                    return r','                return r'),
 ('dns-ttl-min',SI,'max(DNS_TTL_MIN, min(ttl, DNS_TTL_MAX))','min(ttl, DNS_TTL_MAX)'),
 ('dns-ttl-max',SI,'max(DNS_TTL_MIN, min(ttl, DNS_TTL_MAX))','max(DNS_TTL_MIN, ttl)'),
 ('dns-next',SI,'                    if rcode not in (0, 3):\n                        bad.add(srv)\n                        continue\n',''),
 ('dns-udp-bind',SI,'            sk.setblocking(False)\n            sk.bind((u.addr, 0))\n            sk.connect(srv)','            sk.setblocking(False)\n            sk.connect(srv)'),
 ('dns-tcp-bind',SI,'            sk.setsockopt(socket.IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, 1)\n            sk.bind((u.addr, 0))\n','            sk.setsockopt(socket.IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, 1)\n'),
 ('dns-tc',SI,'                    if tc:\n','                    if False:\n'),
 ('dns-cache-max',SI,'        if len(u.cache) >= DNS_CACHE_MAX:\n            u.cache.pop(next(iter(u.cache)))\n',''),
 ('dns-asking',SI,'            if len(u.asking) >= ASKING_MAX:','            if False:'),
 ('dns-name-len',SI,'if not n or len(n) > 253 or not all(LABEL_RE','if not n or not all(LABEL_RE'),
 ('dns-aaaa-nx',SI,'(await self.query(u, name, 28))[0] if rcode != 3 else []','(await self.query(u, name, 28))[0]'),
 ('prefer',SI,'            if i and name:\n                self._prefer(s.user, name, ip)\n',''),
 ('addr-deny-each',SI,'        ips = [ip for ip in ips if not self.conf.denied(ip)]\n        if not ips:','        if self.conf.denied(ips[0]):'),
 ('pipe-dirty',SI,'if empty and p[2] >= self.full and','if p[2] >= self.full and'),
 ('pipe-small',SI,'if empty and p[2] >= self.full and','if empty and'),
 ('pump-copy',SI,'                if e.errno in FD_ERRORS:\n                    self.copy()\n                else:\n                    self.s.close()\n                return','                self.s.close()\n                return'),
 ('copy-left',SI,'        while left:\n            left -= self.src.recv_into(buf, left) or left\n','        if left:\n            self.src.recv_into(buf, COPY_MAX)\n'),
 ('pump-nap',SI,'        pause = tcpmem.nap(self.miss)\n','        pause = None\n'),
 ('shut-wr',SI,'            try:\n                self.dst.shutdown(socket.SHUT_WR)\n            except OSError:\n                pass\n            self.s.half()','            self.s.half()'),
 ('half-one',SI,'        if self.halves >= 2:','        if self.halves >= 1:'),
 ('broken-last',SI,'        if self.lost is None or self.lost.done:     # от dead уже пришёл обычный конец и отдан — добавить нечего','        if True:'),
 ('rst-wait',SI,'if p.done and n <= 0 or dead or quiet >= RST_WAIT:','if p.done and n <= 0 or dead:'),
 ('rst-tail',SI,'if p.done and n <= 0 or dead or quiet >= RST_WAIT:','if p.done or dead or quiet >= RST_WAIT:'),
 ('abort-linger',SI,'                    sk.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))\n','                    pass\n'),
 ('close-pre',SI,'        if self.pkey is not None:\n            self.srv.pre_done(self)   # место','        if False:\n            self.srv.pre_done(self)   # место'),
 ('look',SI,'            self.prune()\n            self.look()\n','            self.prune()\n'),
 ('keepalive-cli',SI,'                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)\n                _keepalive(c)\n','                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)\n'),
 ('keepalive-out',SI,'        out.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)\n        _keepalive(out)\n','        out.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)\n'),
 ('nodelay-cli',SI,'                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)\n',''),
 ('nodelay-out',SI,'        out.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)\n',''),
 ('lowat',SI,'        _lowat(s.cli, LOWAT)\n        _lowat(out, LOWAT)\n',''),
 ('ceiling',SI,'            self.srv.ceil.add(self)\n','            pass\n'),
 ('ceiling-recv',SI,'recv=False)     # память ядра','recv=True)     # память ядра'),
 ('acc-allowed',SI,'            if not self.conf.allowed(ip):','            if False:'),
 ('acc-key',SI,'self.pre.get(key, 0) >= PRE_PER_KEY','False'),
 ('acc-net',SI,'(net != key and len(self.pre_net.get(net, ())) >= PRE_PER_NET)','False'),
 ('acc-total',SI,'(self.pre_total >= PRE_TOTAL and not self._evict())','False'),
 ('acc-sessions',SI,'len(self.sessions) >= SESSIONS_MAX or','False or'),
 ('evict-big',SI,'net = max(self.pre_net, key=lambda n: len(self.pre_net[n]))','net = next(iter(self.pre_net))'),
 ('hand-secs',SI,'req = await asyncio.wait_for(self.handshake(s), HANDSHAKE_SECS)','req = await self.handshake(s)'),
 ('user-max',SI,'            if len(s.user.sessions) > USER_SESSIONS_MAX:','            if False:'),
 ('fail-net',SI,'((k1, FAIL_MAX), (k2, FAIL_NET_MAX))','((k1, FAIL_MAX),)'),
 ('fail-window',SI,'            if q[0] <= now - FAIL_WINDOW:\n                q[:] = [t for t in q if t > now - FAIL_WINDOW]\n',''),
 ('fail-pair',SI,'            if seen.get(pair, now - FAIL_WINDOW) > now - FAIL_WINDOW:\n                return\n',''),
 ('fail-pair-len',SI,'hashlib.blake2b(bytes([len(login)]) + login + pw,','hashlib.blake2b(login + pw,'),
 ('fail-keys-max',SI,'                if len(self.fails) >= FAIL_KEYS_MAX:','                if False:'),
 ('fail-right',SI,'good = u is not None and hmac.compare_digest(h, u.hash) and not limited','good = u is not None and hmac.compare_digest(h, u.hash)'),
 ('hash-always',SI,'h = digest(u.salt if u else DUMMY_SALT, pw)','h = digest(u.salt, pw) if u else ""'),
 ('auth-ver',SI,'        if v != 1:\n            return None\n',''),
 ('day-prune',SI,'while self.fail_hours and self.fail_hours[0][0] + 3600 <= now - DAY:','while False:'),
 ('method',SI,'        if M_USERPASS not in methods:','        if False:'),
 ('bind-out',SI,'        _keepalive(out)\n        out.bind((addr, 0))\n','        _keepalive(out)\n'),
 ('udp-bind',SI,'            self.out.bind((user.addr, 0))\n','            pass\n'),
 ('udp-frag',SI,'if n < 10 or mv[0] or mv[1] or mv[2]:','if n < 10:'),
 ('udp-denied',SI,'                if self.conf.denied(ip):\n                    raise Refuse(REP_NOT_ALLOWED)\n                dst','                dst'),
 ('udp-held',SI,'a.held + size > UDP_HELD_MAX or','False or'),
 ('udp-user-held',SI,'a.user.held + size > USER_HELD_MAX','False'),
 ('udp-names',SI,'(q is None and len(a.pending) >= UDP_NAMES_MAX)','False'),
 ('udp-pktinfo',SI,'            _want_pktinfo(sk)\n',''),
 ('udp-anc-if',SI,'keep = ifi if dst[0] == 0xFE and dst[1] & 0xC0 == 0x80 else 0','keep = 0'),
 ('udp-dsts-max',SI,'                if len(a.dsts) < DSTS_MAX:\n                    a.dsts[k] = dst','                a.dsts[k] = dst'),
 ('udp-hdrs-max',SI,'                if len(a.hdrs) < 256:\n                    a.hdrs[src] = h','                a.hdrs[src] = h'),
 ('udp-place',SI,'            key = (peer_ip(addr), addr[1], port)','            key = (peer_ip(addr), addr[1], self.main)'),
 ('place-keep',SI,'            x.last, x.until = login, time.monotonic() + PORT_KEEP','            x.last, x.until = login, 0.0'),
 ('silent-heard',SI,'if x.silent < (SILENT_MAX if x.heard else 1):','if x.silent < 1:'),
 ('silent-seen',SI,'        if a.group is not None and any(b.seen >= a.at for b in a.group.binds.values()):\n            x.silent = 0\n            return\n',''),
 ('deaf-one',SI,'            if x is None or not x.heard:\n                self.deaf[s.ip] = time.monotonic() + 2 * ASSOC_TURN\n',''),
 ('turn',SI,'if self.udp and cport == 0 and (place in self.turns or self._others(place, s.user.login)):','if False:'),
 ('turn-gone-client',SI,'            self.loop.add_reader(s.cli.fileno(), self.on_ctl_conn, s)      # клиент ушёл','            pass      # клиент ушёл'),
 ('handover',SI,'                if out is not None and self._hand_over(g, out):','                if False:'),
 ('unspare',SI,'            self._unspare(y)\n        w = self.waiting','            pass\n        w = self.waiting'),
 ('settle-quiet',SI,'            wait = b.seen + ASSOC_QUIET - now','            wait = 0'),
 ('gone-mark',SI,'self._foreign(key, free[0].user.login, now)','False'),
 ('ambiguous',SI,'len({y.user.login for y in free}) > 1 or','False or'),
 ('cport-exact',SI,'a = next((y for y in w if y.cport == key[1]), None)','a = next((y for y in w if y.cport), None)'),
 ('drop-held',SI,'        b.user.held -= b.held             # его датаграммы больше не ждут имён\n',''),
 ('reload-abort',SI,'            for s in list(old.sessions):\n                s.abort()\n                drop += 1\n',''),
 ('reload-asking',SI,'            for f in list(old.asking.values()):\n                f.cancel() ','            for f in ():\n                f.cancel() '),
 ('reload-dsts',SI,'            b.dsts.clear() ','            pass '),
 ('reload-side',SI,'        for s in [s for s in self.sessions if not new.allowed(s.ip)]:','        for s in []:'),
 ('reload-dns-cache',SI,'                if new.dns == self.conf.dns:\n                    n.cache','                if True:\n                    n.cache'),
 ('reload-bind-user',SI,'                        for b in a.group.binds.values():\n                            b.user = n\n',''),
 ('reload-seen',SI,'            if n is not None:\n                n.seen = old.seen ','            if False:\n                n.seen = old.seen '),
 ('ctl-uid',SI,'            if uid not in (0, os.geteuid()):\n                return\n',''),
 ('ctl-umask',SI,'        old = os.umask(0o077) ','        old = os.umask(0o000) '),
 ('ctl-cut',SI,'            if cut or not (fds or stay.get("udp")):','            if not (fds or stay.get("udp")):'),
 ('ctl-none',SI,'            if cut or not (fds or stay.get("udp")):','            if cut:'),
 ('ctl-spare',SI,'                while self._spare:        # место','                while False:        # место'),
 ('ctl-refill',SI,'            c.close()\n            self._spare_fill() ','            c.close() '),
 ('ctl-max',SI,'                if len(buf) > CTL_MAX:\n                    raise ValueError("message too long")\n',''),
 ('cut-user',SI,'for s in u.sessions if (u.addr, s.site) in want]','for s in u.sessions if s.site in {x[1] for x in want}]'),
 ('rest',SI,'                    self._rest(lsock, self.on_accept, lsock)\n                return','                    pass\n                return'),
 ('nofile',SI,'        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))','        pass'),
 ('box-1080',SB,' | {1080} | wginput.EXIT_PORTS',' | wginput.EXIT_PORTS'),
 ('box-reserve-avoid',SB,'    return [p for p in socksinput.extra_ports(port) if p not in bad]','    return socksinput.extra_ports(port)'),
 ('box-giveway-main',SB,'if port not in (got.get("udp") or []) or port in (got.get("tcp") or []):','if port not in (got.get("udp") or []):'),
 ('box-first',SB,'            if 2 <= off < n.num_addresses - 1:','            if 0 <= off < n.num_addresses:'),
 ('box-capacity',SB,'    if len(sc.peers) > capacity(str(n)):\n        raise','    if False:\n        raise'),
 ('box-guard-old',SB,'    _write(path, sc.render(), 0o600)\n    if net:\n        try:\n            os.unlink(guard_path(hd))','    _write(path, sc.render(), 0o600)\n    if net:\n        try:\n            pass'),
 ('box-bad-conf',SB,'            raise system.SysError(Msg("sys.socks_bad_conf", file=os.path.join(hd, CONF_NAME)))','            pass'),
 ('box-waiting',SB,'        if not after:\n            done.append("waiting")\n            return None\n',''),
 ('box-write-mode',SB,'        os.fchmod(fd, mode)\n','        pass\n'),
 ('box-write-tmp',SB,'            os.unlink(tmp)          # недописанный','            pass          # недописанный'),
 ('box-users-twin',SB,'if not login or not pw or not ip or login in logins or \\\n','if not login or not pw or not ip or \\\n'),
 ('box-run-mode',SB,'RUN_MODE = 0o1770','RUN_MODE = 0o770'),
 ('box-dir-mode',SB,'    if os.stat(_panel(hd)).st_mode & 0o777 != 0o700:\n        os.chmod(_panel(hd), 0o700)\n',''),
 ('box-conf-owner',SB,'if json.load(f) == cfg and (st.st_uid, st.st_gid, st.st_mode & 0o777) == (*_owner(), 0o640):','if json.load(f) == cfg:'),
 ('box-dns-panel',SB,'    if s.get("panel_dns") and lay and lay.get("router"):\n        return [lay["router"]]\n',''),
 ('box-public-order',SB,'        got = sorted({ipaddress.ip_address','        got = list({ipaddress.ip_address'),
 ('box-public-keep',SB,'            _public[name] = (old, time.monotonic() + PUBLIC_RETRY)','            _public[name] = ([], time.monotonic() + PUBLIC_RETRY)'),
 ('fw-local-self',SB,'\\t\\tfib saddr type local {verdict}\\n','\\n'),
 ('fw-also',SB,'    ports = {int(port), *(int(p) for p in also)}','    ports = {int(port)}'),
 ('fw-reserve-udp',SB,'            + (f"\\t\\tudp dport {_set(more)} {tag}" if more else "") + "\\t}\\n"','            + "\\t}\\n"'),
 ('fw-tail',SB,'tail = "\\t\\tdrop\\n" if not accept.get("internet") else ""','tail = ""'),
 ('fw-order',SB,'    _nft_host(text or f"table inet {FW_TABLE}\\ndelete table inet {FW_TABLE}\\n")\n    done =','    done ='),
 ('fw-odd-syn',SB,'    if "--syn" in r:\n        i = r.index("--syn")\n        return i > 0 and r[i - 1] == "!"\n',''),
 ('fw-seen',SB,'    if act not in chains or act in seen:','    if act not in chains:'),
 ('fw-neg',SB,'        if w in flags and (i == 0 or r[i - 1] != "!"):','        if w in flags:'),
 ('fw-drop-tag',SB,'grep -- "--comment {tag}-"','grep -- "--dport"'),
 ('fw-tries',SB,'FW_TRIES = 3 ','FW_TRIES = 0 '),
 ('body-cap',SB,'"CapDrop": ["ALL"], "CapAdd": ["NET_ADMIN", "SETUID", "SETGID"]','"CapAdd": ["NET_ADMIN", "SETUID", "SETGID"]'),
 ('body-ro',SB,'"ReadonlyRootfs": True','"ReadonlyRootfs": False'),
 ('body-newpriv',SB,'"SecurityOpt": ["no-new-privileges"]','"SecurityOpt": []'),
 ('body-bind',SB,'"Binds": [f"{hd.rstrip(\'/\')}/{RUN}:{config.SOCKS_DIR}"]','"Binds": [f"{hd.rstrip(\'/\')}:{config.SOCKS_DIR}"]'),
 ('body-health',SB,'"Healthcheck": {"Test": ["NONE"]},',''),
 ('fits-mode',SB,'    if mode_of(info) != ("host" if lay.get("host") else "container"):\n        return "another mode"\n',''),
 ('fits-image',SB,'    if want_image and info.get("Image") != want_image:\n        return "a new image"\n',''),
 ('stop-order',SB,'    if ((info.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name") != "no":\n        system','    if False:\n        system'),
 ('remove-fw',SB,'    done += fw_drop(native)\n    return done','    return done'),
 ('remove-host-first',SB,'    done = host_down(native, d) if host else []','    done = []'),
 ('cable-clash',SB,'if cur and not any(n.version == 4 and n.overlaps(ipaddress.ip_network(cur)) for n in nets):','if cur:'),
 ('cable-half',SB,'        except Exception:\n            drop_cable(pid)\n            raise\n','        except Exception:\n            raise\n'),
 ('local-hosts-skip',SB,'            if str(x.get("ifname") or "").startswith(LOCAL_SKIP):\n                continue\n',''),
 ('start-noguard',SS,'        _run(["nft", "-f", "-"], CLOSED)\n        return "none"','        return "closed"'),
 ('start-broken',SS,'            return "broken"','            return "closed"'),
 ('start-root',SS,'    if os.geteuid() == 0 or os.getuid() == 0:\n        raise OSError("still root")\n',''),
 ('start-groups',SS,'    os.setgroups([])\n',''),
 ('start-drop',SS,'    drop_privileges(UID)\n',''),
 ('start-link',SS,'routes(h, link if good else None)','routes(h, link)'),
 ('start-term',SS,'    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)) ','    pass '),
 ('grd-v6',RN,'    out = ["\\t\\tmeta nfproto ipv6 drop",\n           f"\\t\\tip daddr {subnet} drop",','    out = [f"\\t\\tip daddr {subnet} drop",'),
 ('grd-own',RN,'           f"\\t\\tip daddr {subnet} drop",\n           f\'\\t\\tip saddr {subnet} oifname',"           f'\\t\\tip saddr {subnet} oifname"),
 ('grd-in',RN,'ip daddr {subnet} ct state established,related accept\',\n           "\\t\\tdrop"]\n    dns','ip daddr {subnet} accept\',\n           "\\t\\tdrop"]\n    dns'),
 ('grd-dns',RN,'f"\\t\\tip saddr {subnet} meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {dns_to}:53\\n\\t}}\\n")\n    return (f"# awgr-guard kind=socks','f"\\t\\tip saddr {subnet} meta l4proto {{ udp }} th dport 53 dnat ip to {dns_to}:53\\n\\t}}\\n")\n    return (f"# awgr-guard kind=socks'),
 ('eng-off-order',ES,'                if (self._socks_host_off(t) if host else socksbox.stop()):','                if socksbox.stop():'),
 ('eng-clash',ES,'        if self._socks_clash(t, hd, awg_net, wg_net):','        if False:'),
 ('eng-place',ES,'                (wg_net or place) if place else None, ','                wg_net or place, '),
 ('eng-last',ES,'                srv = last          # прежний вход жив','                pass          # прежний вход жив'),
 ('eng-fwoff',ES,'            self._socks_gone()\n            self._socks_fw_off()\n            self._off_files','            self._socks_gone()\n            self._off_files'),
 ('eng-holder',ES,'            if who == "other":\n                self._socks_port_taken(port, busy)\n                return\n            if who == "?"','            if who == "?"'),
 ('eng-guarded',ES,'if srv is None or getattr(self, "_socks_guarded", None) != srv.key:','if srv is None:'),
 ('eng-ruleset',ES,'elif not t.socks_net or t.socks_net not in (getattr(self, "ruleset", None) or ""):','elif not t.socks_net:'),
 ('eng-applied',ES,'            if config.SOCKS_IFACE not in getattr(self, "_applied_ifaces", ()):\n                return              # правила хоста','            if False:\n                return              # правила хоста'),
 ('eng-hostup',ES,'        if config.SOCKS_IFACE not in getattr(self, "_applied_ifaces", ()):\n            return                  # правила с кабелем','        if False:\n            return                  # правила с кабелем'),
 ('eng-conf-sum',ES,'        if got.get("conf") != socksbox.conf_sum(srv.hd):','        if False:'),
 ('eng-ports-before',ES,'        self._socks_prog_ports = {port, *self._socks_prog_ports}\n        try:\n            ans','        try:\n            ans'),
 ('eng-refused',ES,'        if ans.get("ok") is False: ','        if False: '),
 ('eng-seen-key',ES,'if c.get("proto") == "socks" and c.get("enabled")}\n        try:\n            got = socksbox.seen','if c.get("proto") == "socks"}\n        try:\n            got = socksbox.seen'),
 ('eng-seen-gone',ES,'        self.socks_seen = {pk: t for pk, t in was.items() if pk in here} | {','        self.socks_seen = {pk: t for pk, t in was.items()} | {'),
 ('eng-mute',ES,'        if not mute["said"] and now - mute["since"] >= SOCKS_MUTE:','        if False:'),
 ('eng-wait',ES,'            self.wake.set()\n            return\n\n    def _sync_wg_host','            return\n\n    def _sync_wg_host'),
 ('gone-table',ES,'        if way is None:\n            return "the guard table"\n','        if way is None:\n            return None\n'),
 ('gone-closed',ES,'        if lin and not way:\n            return "the way to the router (the guard is a closed one)"\n',''),
 ('gone-local',ES,'            return "the users\' local route"\n','            pass\n'),
 ('gone-rule',ES,'            return "the rule of the guard"\n        if not any(r.get("dst") == "default" and r.get("gateway") == lay["ready"]','            pass\n        if not any(r.get("dst") == "default" and r.get("gateway") == lay["ready"]'),
 ('closed-put',ES,'                srv.ns(["nft", "-f", "-"], input=routernet.socks_closed_ruleset(), timeout=30)\n','                pass\n'),
 ('usr-login-taken',US,'                if login in socksbox.logins(sc):\n                    raise UserError','                if False:\n                    raise UserError'),
 ('usr-local-host',US,'            host, warn = own if own in local else local[0], False','            host, warn = own or local[0], False'),
 ('usr-none',US,'    if not any(out.values()):\n        raise UserError(Msg("srv.socks_accept_none"))\n',''),
 ('chk-login',CK,'if not isinstance(v, str) or not SOCKS_LOGIN_RE.fullmatch(v):','if not isinstance(v, str) or not SOCKS_LOGIN_RE.match(v):'),
 ('chk-pass',CK,'if not isinstance(v, str) or not SOCKS_PASSWORD_RE.fullmatch(v):','if not isinstance(v, str) or not SOCKS_PASSWORD_RE.match(v):'),
 ('js-mask',CJ,'cfg.url.replace(/^(socks5:\\/\\/[^:@]*:)[^@]*@/, "$1••••@")','cfg.url'),
 ('js-hint-local',SJ,' || (V.accept || {}).internet === false) return "";',') return "";'),
]
FIRST = "socks socksbox ch5 ch5b sh2 sh2b socks2 socks3 socks4 socks5 socks7 socks8 socks9 ch9 s32h socks6 sh3 router texts ui".split()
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

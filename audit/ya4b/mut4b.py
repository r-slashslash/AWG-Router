"""Держит ли тест: по одной поломке на защиту части 4б (выходы SOCKS5). python3 -I mut4b.py <код> <потоков> <файл итога> [--all] [--shard=k/n] [имена]"""
import collections, concurrent.futures as cf, os, shutil, subprocess, sys, tempfile
CODE, J, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SHARD = next((tuple(map(int, a[8:].split("/"))) for a in sys.argv if a.startswith("--shard=")), (0, 1)); REST = [a for a in sys.argv[4:] if a != "--all" and not a.startswith("--shard=")]; ALL = "--all" in sys.argv; ONLY = set(REST)
SO,SK,SX,TM,TN,NG,SH,RT,RD="app/socksout.py","app/socks.py","app/engine/sox.py","app/tcpmem.py","app/engine/tunnels.py","app/nftgen.py","app/engine/share.py","app/engine/routes.py","app/nftread.py"
M=[
 ("КОНТРОЛЬ",SO,"HAND_EVERY = 1.0 ","HAND_EVERY = 1.00 "),
 # --- socks.py: проверка прокси
 ("chk-second",SK,"for target in CHECK_TARGETS:\n        try:\n            ms","for target in CHECK_TARGETS[:1]:\n        try:\n            ms"),
 ("chk-data",SK,"target, data=True, mark=","target, data=False, mark="),
 ("chk-empty",SK,"                if not s.recv(1):\n                    raise SocksError(Msg(\"socks.no_data\"))      # закрыли, ничего не ответив","                s.recv(1)"),
 ("chk-mark",SK,"            s.setsockopt(socket.SOL_SOCKET, 36, int(mark))        # SO_MARK\n",""),
 ("chk-login-ans",SK,"            if _recv(s, 2)[1] != 0:\n                raise SocksError(Msg(\"socks.auth_failed\"))","            _recv(s, 2)"),
 ("chk-ver",SK,"        if ver != 5:\n            raise SocksError(Msg(\"socks.not_socks5\"))\n",""),
 ("chk-refused",SK,"        if head[1] != 0:\n            raise SocksError(Msg(\"socks.connect_failed\", code=head[1], reason=REPLY.get(head[1], \"?\")))\n",""),
 ("chk-domain-reply",SK,"{1: 4, 4: 16}.get(atyp) or _recv(s, 1)[0]","{1: 4, 4: 16}.get(atyp) or 4"),
 ("chk-argv-pw",SK,"input=json.dumps({**conf, \"host\": ip}), timeout=timeout,","input=json.dumps({**conf, \"host\": conf[\"host\"]}), timeout=timeout,"),
 ("chk-burst-login",SK,"got[1] == (2 if user else 0) and (not user or got[3] == 0) and got[-2] == 5","got[1] == (2 if user else 0) and got[-2] == 5"),
 ("chk-burst-none",SK,"    if len(got) < 2 or got[0] != 5:\n        return None\n","    if len(got) < 2 or got[0] != 5:\n        return False\n"),
 # --- socksout: адреса и настройки
 ("relay-loop",SO,"a.is_unspecified or a.is_loopback or","a.is_unspecified or"),
 ("relay-zero",SO,"a.is_unspecified or a.is_loopback or","a.is_loopback or"),
 ("relay-priv",SO," or (a.is_private and not p.is_private)",""),
 ("relay-fam",SO,"if a.version != p.version or ","if "),
 ("whole-df",SO,"IP_MTU_DISCOVER)), 0)","IP_MTU_DISCOVER)), 2)"),
 ("keep-alive",SO,"    s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)\n",""),
 ("user-timeout",SO,"                   (socket.TCP_USER_TIMEOUT, GONE_MS), (TCP_NOTSENT_LOWAT, LOWAT)):","                   (TCP_NOTSENT_LOWAT, LOWAT)):"),
 ("lowat0",SO,"(socket.TCP_USER_TIMEOUT, GONE_MS), (TCP_NOTSENT_LOWAT, LOWAT)):","(socket.TCP_USER_TIMEOUT, GONE_MS)):"),
 ("conf-login-long",SO,"            if len(user) > 255 or len(pw) > 255:","            if False:"),
 ("conf-listen",SO,"if x[\"exit\"] not in self.exits or lim is not None and lim not in self.limits:","if False:"),
 ("same-proxy-mark",SO,"for k in (\"ip\", \"port\", \"user\", \"password\", \"mark\"))","for k in (\"ip\", \"port\", \"user\", \"password\"))"),
 ("same-proxy-pw",SO,"for k in (\"ip\", \"port\", \"user\", \"password\", \"mark\"))","for k in (\"ip\", \"port\", \"user\", \"mark\"))"),
 # --- предел скорости
 ("fair-new-first",SO,"p = (self.new or self.old).popleft()","p = (self.old or self.new).popleft()"),
 ("fair-lent",SO,"            self.lent[0].take(n - self.lent[1])\n            self.lent = None","            self.lent = None"),
 ("fair-udp-half",SO,"room = self.half if self.timer is not None else self.tokens + self.slack","room = self.tokens + self.slack"),
 ("fair-quiet",SO,"            if quiet:\n                room = max(room, self.tokens + 3 * self.slack)\n",""),
 ("fair-debt",SO,"self.half = max(-self.slack, self.half - n)","self.half = self.half - n"),
 ("fair-back-half",SO,"                self.half = min(self.slack, self.half + n)\n\n","\n"),
 ("fair-drop",SO,"        for p in [*self.new, *self.old]:\n            p.again()\n",""),
 # --- TCP
 ("pipe-dirty",SO,"        if empty and p[2] >= PIPE and","        if p[2] >= PIPE and"),
 ("got-count",SO,"        s.ex.bytes[self.i] += k\n",""),
 ("held-max",SO,"SLIM if self.slim or prog.held >= HELD_MAX else LOWAT","SLIM if self.slim else LOWAT"),
 ("push-rest",SO,"            if self.n < len(data) - k:\n                self.s.abort()                # начало потерять нельзя: лучше обрыв\n                return\n",""),
 ("push-count",SO,"        for g in self.gates:\n            g.take(len(data))\n        self.got(len(data))","        self.got(len(data))"),
 ("copy-again",SO,"        left = k\n        while left:\n            left -= self.src.recv_into(buf, left) or left\n","        self.src.recv_into(buf, k) if k else 0\n"),
 ("nap",SO,"        pause = tcpmem.nap(self.miss)\n","        pause = None\n"),
 ("lost-last",SO,"            if self.s.lost is not None:\n                self.s.last()\n                return\n",""),
 ("shut-wr",SO,"            with contextlib.suppress(OSError):\n                self.dst.shutdown(socket.SHUT_WR)\n            self.s.half()","            self.s.half()"),
 ("half-both",SO,"        if self.halves >= 2:","        if self.halves >= 1:"),
 ("rst-wait",SO,"        if p.done and n <= 0 or dead or quiet >= RST_WAIT:","        if p.done and n <= 0 or dead:"),
 ("rst-queue",SO,"        if p.done and n <= 0 or dead or quiet >= RST_WAIT:","        if p.done or dead or quiet >= RST_WAIT:"),
 ("cut-linger",SO,"                if not cut:                   # обычный конец: остаток ещё уходит\n                    sk.setsockopt","                if True:\n                    sk.setsockopt"),
 ("px-linger",SO,"        sk.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)      # у принятого — от слушающего сокета (Port)\n",""),
 ("cli-linger",SO,"            self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, LINGER0)\n",""),
 ("opened-none",SO,"            self.abort()                      # отказ сразу, а не молчание\n            return","            return"),
 ("pace-off",SO,"            if p.fast != (rate > (FAST / 4 if p.fast else FAST)):","            if False:"),
 ("slim-off",SO,"        if self.prog.ceil.share() < tcpmem.KEEP:","        if False:"),
 ("slim-forever",SO,"            if p.slim and rate > SLIM_FAST:","            if False:"),
 ("look",SO,"                if p is not None:\n                    s.broken(p.src)","                pass"),
 # --- рукопожатие
 ("dial-mark",SO,"            if ex.mark:\n                s.setsockopt(socket.SOL_SOCKET, SO_MARK, ex.mark)\n            keep(s)","            keep(s)"),
 ("dial-late",SO,"        if self.burst and LOOP.time() < self.end - 0.05:","        if False:"),
 ("dial-offer",SO,"data = (b\"\\x05\\x01\\x02\" + self.login if self.user","data = (b\"\\x05\\x02\\x00\\x02\" + self.login if self.user"),
 ("dial-tardy",SO,"                self.ex.tardy = True          # отвечает","                pass          # отвечает"),
 ("dial-partly-login",SO,"            if self.buf[3]:\n                raise OSError(\"login rejected\")\n            self.arm","            self.arm"),
 ("dial-swallow",SO,"            self.arm(BURST_SECS if self.user else BURST_SLOW)","            pass"),
 ("dial-trust",SO,"(self.user or LOOP.time() - self.ex.proved > BURST_TRUST):","True:"),
 ("dial-method-steps",SO,"        if self.burst:\n            self.steps()\n            return True\n        raise","        raise"),
 ("dial-gone",SO,"        if self.stage == \"burst\":\n            self.steps()\n        else:\n            self.fail(why)","        self.fail(why)"),
 ("dial-login-rej",SO,"        elif self.stage == \"login\" and b[1]:\n            raise OSError(\"login rejected\")\n",""),
 ("dial-refused",SO,"        if h[1]:\n            raise OSError(f\"refused: {REPLY.get(h[1], h[1])}\")\n",""),
 ("dial-learn",SO,"            if self.doubt > 1 or self.ex.missed(self.began):","            if True:"),
 ("dial-learn-quick",SO,"        if self.doubt and LOOP.time() - self.asked < BURST_QUICK and self.ex.burst:","        if self.doubt and self.ex.burst:"),
 ("missed-together",SO,"        if began > self.missed_at:\n","        if True:\n"),
 ("dial-error-clear",SO,"        self.ex.error = None\n        self.done(self.sk, (ip, port))","        self.done(self.sk, (ip, port))"),
 # --- UDP
 ("udp-127",SO,"            if key is None or key[1] == 127 and key[0] == 1:","            if key is None:"),
 ("udp-frag",SO,"and not buf[i * S + 2] and key[0] ==","and key[0] =="),
 ("udp-refused-again",SO,"        if n > 0 and self.tx(fd, tab, n) < 0 and ctypes.get_errno() == errno.ECONNREFUSED:\n            self.tx(fd, tab, n)               # это","        if n > 0:\n            self.tx(fd, tab, n)               # это"),
 ("udp-out-mark",SO,"            if self.ex.mark:\n                o.setsockopt(socket.SOL_SOCKET, SO_MARK, self.ex.mark)\n",""),
 ("udp-out-whole",SO,"            whole(o)                          # с заголовком SOCKS5 она длиннее, чем слал клиент\n",""),
 ("udp-ctl",SO,"        self.loop.on(ctl.fileno(), self.on_ctl)\n",""),
 ("udp-wait-lose",SO,"            else:\n                self.loop.lose(self, key, 1, n)\n        else:","            else:\n                pass\n        else:"),
 ("udp-held",SO,"            if len(self.wait) < UDP_WAIT and self.loop.held + n < UDP_HELD:","            if len(self.wait) < UDP_WAIT:"),
 ("udp-drop-lose",SO,"            self.loop.lose(self, p[3:hl], 1, len(p) - hl)\n","            pass\n"),
 ("udp-stale-retry",SO,"            return now - self.at > UDP_RETRY\n","            return True\n"),
 ("udp-short",SO,"(UDP_SHORT if self.n[0] <= 2 and self.n[1] <= 2 else UDP_IDLE)","UDP_IDLE"),
 ("udp-conn-df",SO,"            transparent(s)\n            whole(s)\n            big(s)\n","            transparent(s)\n            big(s)\n"),
 ("udp-answer-df",SO,"                    transparent(s)\n                    whole(s)\n                    s.bind(of_key(key))","                    transparent(s)\n                    s.bind(of_key(key))"),
 ("udp-client-max",SO,"((mine, UDP_CLIENT if self.prog.ours(src[0]) else UDP_FLOWS), (self.flows.values(), UDP_FLOWS))","((self.flows.values(), UDP_FLOWS),)"),
 ("udp-spoofs",SO,"                if len(self.spoofs) >= SPOOFS:\n                    self.spoofs.pop(next(iter(self.spoofs))).close()\n",""),
 ("udp-cut-pair",SO,"            for k in [k for k in f.conns if (f.src[0], of_key(k)[0]) in pairs]:","            for k in []:"),
 ("udp-regate",SO,"        self.udp.call(self.udp.regate)\n",""),
 ("udp-calls-raise",SO,"                os.eventfd_write(self.wake, 1)        # остальные просьбы — не забыть\n",""),
 ("udp-lose-hdr",SO,"n + k * (28 if key[0] == 1 else 48)","n"),
 # --- программа
 ("stray",SO,"            if site == port.addr or site[0].startswith(\"127.\"):","            if False:"),
 ("client-max",SO,"return self.count >= SESSIONS_MAX or not mine and self.clients.get(client, 0) >= CLIENT_MAX","return self.count >= SESSIONS_MAX"),
 ("sessions-max",SO,"return self.count >= SESSIONS_MAX or not mine and","return not mine and"),
 ("full-mine",SO,"or not mine and self.clients.get(client, 0) >= CLIENT_MAX","or self.clients.get(client, 0) >= CLIENT_MAX"),
 ("accept-fds",SO,"                if e.errno in FD_ERRORS:\n                    self.rest(port.tcp, self.on_accept, port)\n                return\n            c.setblocking","                return\n            c.setblocking"),
 ("cut-ans-udp",SO,"                    ans[\"udp\"] = await self.udp_done() - was\n","                    ans[\"udp\"] = self.udp.cuts - was\n"),
 ("trusted",SO,"        return peer_uid(c) in (0, os.geteuid())","        return True"),
 ("ctl-mask",SO,"        old = os.umask(0o077)                 # чужим — ничего, с самого создания\n","        old = os.umask(0o022)\n"),
 ("beat-udp",SO,"not self.udp.is_alive() or time.monotonic() - self.udp.alive > BEAT_STALE","False"),
 ("oops",SO,"        if isinstance(s, Session):\n            s.abort()\n        elif","        if False:\n            s.abort()\n        elif"),
 ("reload-bad",SO,"        except BAD as e:\n            log(f\"the settings are not read, the old ones stay: {e}\")\n            return {\"ok\": False, \"error\": str(e)}","        except OSError as e:\n            return {\"ok\": False, \"error\": str(e)}"),
 ("apply-cut",SO,"        cut = self.cut(gone)\n        for uid in","        cut = 0\n        for uid in"),
 ("apply-learned",SO,"            ex.burst = learned            # что","            pass            # что"),
 ("apply-strange",SO,"                if not same:\n                    ex.strange()\n",""),
 ("spare-fd",SO,"            if e.errno not in FD_ERRORS or not self._spare:\n                raise\n","            raise\n"),
 ("close-abort",SO,"                s.abort()                     # сбросом: обычный конец выглядел бы докачанным файлом","                s.close()"),
 ("nofile",SO,"        resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))","        pass"),
 ("conns-link",SO,"               if s.client in want and s.link is None}","               if s.client in want}"),
 ("bbr",SO,"                    self.tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, prog.cc.encode())","                    pass"),
 # --- движок
 ("eng-mode",SX,"os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)      # в нём пароли прокси","os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)      # в нём пароли прокси"),
 ("eng-late-port",SX,"        busy = {*last.values(), *bad}","        busy = {*ports.values(), *bad}"),
 ("eng-late-listen",SX,"for p, uid in self._sox_late.items()]","for p, uid in ()]"),
 ("eng-pairs-max",SX,"[:SOX_PAIRS_MAX]\n","\n"),
 ("eng-new-net",SX,"                self._sox_retry = 0.0            # сеть сервера новая: программа не падала — ждать нечего","                pass"),
 ("eng-hung",SX,"if d and (d.key != t.key or d.proc.poll() is not None or self._sox_hung()):","if d and (d.key != t.key or d.proc.poll() is not None):"),
 ("eng-reload-fail",SX,"                    return                       # прежние настройки работают; следующий проход — снова","                    pass"),
 ("eng-kill",SX,"            except subprocess.TimeoutExpired:\n                d.proc.kill()","            except subprocess.TimeoutExpired:\n                pass"),
 ("eng-grace",SX,"        return clock() - r.sox_lost < SOX_GRACE","        return False"),
 ("eng-due",SX,"        return bool(due)","        return False"),
 ("eng-input-local",SX,"\"-m addrtype ! --dst-type LOCAL -j ACCEPT\")","\"-j ACCEPT\")"),
 ("eng-input-add",SX,"        self._sox_input(t, \"add\")\n        return d","        return d"),
 ("eng-input-del",SX,"                self._sox_input(t, \"del\")\n",""),
 ("eng-left",SX,"        return {uid for uid in was - now if uid in runs}","        return set()"),
 ("eng-drops-marks",SX,"            t.ns([sys.executable, CTFLUSH], input=json.dumps(job), check=False, timeout=60)\n        jobs","            pass\n        jobs"),
 ("eng-stray",SX,"        if todo[\"udp\"] and todo[\"who\"]:","        if False:"),
 ("eng-keep-job",SX,"            if rows is None:\n                self._sox_keep(job)\n                return False","            if rows is None:\n                return False"),
 ("eng-more",SX,"            if not got.get(\"more\") or not got[\"conns\"]:\n                return rows","            return rows"),
 ("eng-cut-part",SX,"            part = sorted(todo[\"conns\"])[:CUT_PART]","            part = sorted(todo[\"conns\"])"),
 ("eng-lost-born",SX,"was = self._lost_seen[1] if self._lost_seen[0] == got[\"born\"] else {}","was = self._lost_seen[1]"),
 ("eng-shared-balance",SX,"            if lim and lim[0] in ours and any(uid not in runs for uid in r[\"balance\"]):","            if False:"),
 ("eng-pairs-dom",SX,"            for (_, o), j in zip(p[\"domain\"], p.get(\"dlims\") or ()):       # QUIC","            for (_, o), j in ():       # QUIC"),
 ("eng-probe-drop",SX,"            for way in (\"reject\", \"drop\"):","            for way in (\"reject\",):"),
 ("eng-leave-prio",SX,"    cmds += [f\"route del local default dev lo table","    cmds += [] and [f\"route del local default dev lo table"),
 # --- проверка прокси у движка
 ("hlt-twice",TN,"                    if not got[\"ok\"] and (prev is None or prev[\"ok\"]):","                    if False:"),
 ("hlt-down-often",TN,"(socks.CHECK_EVERY if res[\"ok\"] else socks.CHECK_DOWN)","socks.CHECK_EVERY"),
 ("hlt-fresh",TN,"res[\"ok\"] and now - res[\"at\"] < socks.CHECK_FRESH)","res[\"ok\"])"),
 ("hlt-alive",TN,"        healthy = bool(alive and res and","        healthy = bool(res and"),
 ("hlt-mark",TN,"\"burst\": True, **({\"mark\": r.mark} if getattr(r, \"mark\", 0) else {})}","\"burst\": True}"),
 ("hlt-odd",TN,"                        learned = False if r.burst_odd >= BURST_ODD else learned","                        pass"),
 ("hlt-trigger",TN,"                    if news or ok != bool((self.health.get(uid) or {}).get(\"healthy\")):\n                        self.trigger()","                    if False:\n                        self.trigger()"),
 ("hlt-udp-since",TN,"            res = None                                    # выход запущен заново (другой прокси)","            pass                                    # выход запущен заново (другой прокси)"),
 ("hlt-reresolve",TN,"        if res and not res[\"ok\"] and now - r.started >= RERESOLVE_AFTER and r.socks_ip:","        if False:"),
 ("hlt-rr-res",TN,"                        self._socks_res.pop(uid, None)          # прежний ответ — о прежнем адресе: проверить сразу\n",""),
 # --- дорога
 ("road-block",NG,"           f\"\\t\\tiifname {w} meta mark {config.MARK_BLOCK:#x} {no}\", f\"\\t\\tmeta mark != {{ {every} }} return\",","           f\"\\t\\tmeta mark != {{ {every} }} return\","),
 ("road-icmp",NG,"           f\"\\t\\tiifname {w} meta l4proto icmp ct state related ct mark {{ {known} }} meta mark set {marks[0]:#x} accept\",\n",""),
 ("road-dnat",NG,"           \"\\t\\tct status dnat return\", \"\\t\\tfib daddr type local return\",","           \"\\t\\tfib daddr type local return\","),
 ("road-local",NG,"           \"\\t\\tct status dnat return\", \"\\t\\tfib daddr type local return\",","           \"\\t\\tct status dnat return\","),
 ("road-ctmark",NG,"           f\"\\t\\tct mark & {config.QUIC_CT_BIT:#x} == 0x0 ct mark set meta mark\"]","           ]"),
 ("road-out-new",NG,"            f\"\\t\\toifname {w} ct state new fib saddr type != local drop\", \"\\t}\"]","            \"\\t}\"]"),
 ("road-tcp-reset",NG,"    if reject:\n        out.append(\"\\t\\tmeta l4proto tcp reject with tcp reset\")\n",""),
 ("road-local-last",RT,"                elif not add_only:\n                    cmds.append(f\"route replace local default dev lo src 127.0.0.1 table {table}\")","                else:\n                    cmds.append(f\"route replace local default dev lo src 127.0.0.1 table {table}\")"),
 ("road-src",RT,"local default dev lo src 127.0.0.1 table {table}\")","local default dev lo table {table}\")"),
 ("road-nets-unknown",RT,"                elif not add_only and (nets or not sox):","                elif not add_only:"),
 ("road-link-net",RT,"return sorted({n for n in [*self.own_nets(t), link] if","return sorted({n for n in [*self.own_nets(t)] if"),
 # --- память TCP
 ("mem-share",TM,"SHARE = 0.5  ","SHARE = 5.0  "),
 ("mem-gentle",TM,"most = max(most, buf - self.idle[sk][3] * GENTLE)","pass"),
 ("mem-others",TM,"        others = max(0, used - self.total) if used is not None else 0","        others = 0"),
 ("mem-least",TM,"return max(self.low * LEAST, min(","return max(0, min("),
 ("mem-open",TM,"        size = min(was, max(2 * L_MIN, each / 2)) if each < ROOMY else was","        return"),
 ("mem-let",TM,"        if need * OPEN - buf > self.left:\n            return False\n",""),
 ("mem-still",TM,"        rows = [r for r in rows if not r[6]]\n",""),
 ("mem-reserve",TM,"        room = max(room - sunk, self.low * RESERVE)","        room = max(room - sunk, 0)"),
 ("mem-widen",TM,"            if not way and self.L is None and sk in self.thin:\n                self._widen(sk, buf)",""),
 ("mem-duty",TM,"max(SOON if total > room / 3 or self.let else EVERY, (self.cpu() - c0) * DUTY)","SOON if total > room / 3 or self.let else EVERY"),
 ("mem-free-other",TM,"(2 if way else 1) if other else 0)","0)"),
 ("mem-forget",TM,"        self.big.discard(s)\n        self.alive.pop(s, None)\n        for sk in s.socks:\n            self.leave(sk)","        pass"),
 # --- доли общего предела
 ("shr-order",SH,"            want = other(max(p.kern, new[(j, w)]))","            want = other(new[(j, w)])"),
 ("shr-gone",SH,"                new[(j, w)] = 1.0\n                p.last = None\n                continue","                continue"),
 ("shr-miss",SH,"        if self._share_bad >= MISSES:","        if False:"),
 ("shr-calm",SH,"        if busy[0] and calm[1]:","        if busy[0]:"),
 ("shr-newset",SH,"            for p in self._parts.values():\n                p.last = None                             # счётчики в новом наборе — с нуля\n",""),
 ("rd-seq",RD,"                if seq == self.seq:                       # поздний ответ на прошлый вопрос — мимо\n","                if True:\n"),
]
FIRST = "shch2 s31e s31f s31g s32a s32d s32h s31h s32e s32c yu4 v125_p31e exit_traffic rules v124_rules v121 v122 v126_l v126_l3 v126_t s42 s51 shch1 shch3 v125 router socks socks2 texts".split()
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

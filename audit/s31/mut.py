"""Поломки части 3а: каждая — замена в копии репозитория; названный тест обязан покраснеть. mut.py [номер …]"""
import concurrent.futures as cf, os, re, shutil, subprocess, sys
SRC = "/home/claude/awg-router"
P, M, S = "app/socksout.py", "app/tcpmem.py", "app/socks.py"
H, R, A, L, C, B, U, K, X, N = ("HandshakeTest", "RelayTest", "AcceptTest", "LimitTest", "ControlTest", "BatchTest", "UdpLoopTest", "CeilingTest", "RealRoadTest", "AddressTest")
MUT = [
 # рукопожатие
 (P, 'data = (b"\\x05\\x01\\x02" + self.login if self.user else b"\\x05\\x01\\x00") + self.req', 'data = (b"\\x05\\x01\\x02" + self.login if self.user else b"\\x05\\x01\\x00")', H),
 (P, 'if self.burst:\n            # логин', 'if False:\n            # логин', H),
 (P, 'self.burst, self.doubt = ex.burst, False', 'self.burst, self.doubt = True, False', H),
 (P, 'if self.burst and len(self.buf) >= 2 and LOOP.time() < self.end - 0.05:', 'if False:', H),
 (P, 'self.arm(DIAL_SECS)               # вошли', 'pass               # вошли', H),
 (P, 'elif was < 2 <= n and (self.user or LOOP.time() - self.ex.proved > BURST_TRUST):', 'elif was < 2 <= n:', H),
 (P, 'if self.doubt and LOOP.time() - self.asked < BURST_QUICK and self.ex.burst:', 'if self.doubt and self.ex.burst:', H),
 (P, 'self.ex.burst = False             # пачка', 'pass             # пачка', H),
 (P, '''        elif self.stage == "burst" and (len(self.buf) >= 2 or why == "closed by the proxy"):
            self.steps()''', '''        elif False:
            self.steps()''', H) if False else (P, '''        if self.stage == "burst" and (len(self.buf) >= 2 or why == "closed by the proxy"):''', '''        if False:''', H),
 (P, '(2,) if self.user and self.burst else (0, 2)', '(0, 2) if self.user and self.burst else (0, 2)', H),
 (P, 'data = b"\\x05\\x02\\x00\\x02" if self.user', 'data = b"\\x05\\x01\\x02" if self.user', H),
 (P, 'raise OSError(f"refused: {REPLY.get(h[1], h[1])}")', 'pass', H),
 (P, 'if self.user and b[3]:\n                raise OSError("login rejected")', 'if False:\n                raise OSError("login rejected")', H),
 (P, 'n = {1: 6, 4: 18, 3: 1}.get(h[3])', 'n = {1: 6, 4: 6, 3: 1}.get(h[3])', H),
 (P, 'b[0] + 2, "tail3"', 'b[0] + 1, "tail3"', H),
 (P, 'self.to, self.user, self.login = (ex.ip, ex.port), ex.user, ex.login', 'self.to, self.user, self.login = (ex.ip, ex.port), ex.user, None', H) if False else (P, 'b"\\x05\\x01\\x02" + self.login', 'b"\\x05\\x01\\x02" + self.ex.login', H),
 (P, 'self.next(self.login, 2, "login")', 'self.next(self.ex.login, 2, "login")', H),
 (P, '            self.abort()                      # отказ сразу', '            self.close()                      # отказ сразу', H),
 (P, 'self.ex.error = None\n        self.done', 'self.done', H),
 (P, 'if now - self.said.get(text, -LOG_EVERY) >= LOG_EVERY:', 'if True:', H),
 (P, 'learned = ex.burst if ex.d["burst"] == d["burst"] and Conf.same_proxy(ex.d, d) else d["burst"]', 'learned = d["burst"]', H),
 (P, 'learned = ex.burst if ex.d["burst"] == d["burst"] and Conf.same_proxy(ex.d, d) else d["burst"]', 'learned = ex.burst', H),
 (S, 'return len(got) == need and got[1]', 'return got[1]', "BurstCheckTest"),
 (S, 'if len(got) < 2 or got[0] != 5:\n        return None', 'if False:\n        return None', "BurstCheckTest"),
 (S, 'if conf.get("burst") else {}', 'if True else {}', "BurstCheckTest"),
 (S, '**({"burst": d["burst"]} if "burst" in d else {})', '', "BurstCheckTest"),
 # передача
 (P, '''        if self.s.lost is None:
            self.s.broken(self.src)
        return not self.s.closed''', '''        self.s.close()
        return False''', R),
 (P, '''if self.s.lost is not None:
                self.s.last()''', '''if False:
                self.s.last()''', R),
 (P, 'if p.done and n <= 0 or dead or quiet >= RST_WAIT:', 'if p.done or dead or quiet >= RST_WAIT:', R),
 (P, 'if empty and p[2] >= PIPE and len', 'if p[2] >= PIPE and len', R),
 (P, 'self.s.prog.pipes.give(self.pipe, self.n == 0)', 'self.s.prog.pipes.give(self.pipe, True)', R),
 (P, 'return self.copy(most)', 'return 0', R),
 (P, 'left -= self.src.recv_into(buf, left) or left', 'left -= self.src.recv_into(buf, min(left, 9)) and left', R),
 (P, '''                self.dst.shutdown(socket.SHUT_WR)
            self.s.half()''', '''                pass
            self.s.half()''', R),
 (P, 'if self.halves >= 2:', 'if self.halves >= 1:', R),
 (P, '(TCP_NOTSENT_LOWAT, LOWAT)', '(TCP_NOTSENT_LOWAT, 1 << 30)', R),
 (P, '(socket.TCP_USER_TIMEOUT, GONE_MS), ', '', R),
 (P, 'self.tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, prog.cc.encode())', 'pass', R),
 (P, '''                except OSError:
                    prog.no_cc = True''', '''                except ValueError:
                    prog.no_cc = True''', R),
 (P, 'p.fast = not p.fast', 'pass', R),
 (P, 'if isinstance(s, Session):\n            s.abort()', 'if False:\n            s.abort()', R),
 (P, 'self.s.prog.held += self.n\n', 'self.s.prog.held += self.n + 1\n', R),
 (P, '''            self.blocked = False
            self.s.prog.held -= self.n
            LOOP.remove_writer(self.dfd)
        self.give()''', '''            self.blocked = False
            LOOP.remove_writer(self.dfd)
        self.give()''', R),
 # приём
 (P, 'if site == port.addr or site[0].startswith("127."):', 'if site[0].startswith("127."):', A),
 (P, 'if site == port.addr or site[0].startswith("127."):', 'if site == port.addr:', A),
 (P, 'self.count >= SESSIONS_MAX or ', '', A),
 (P, ' or self.clients.get(peer[0], 0) >= CLIENT_MAX', '', A),
 (P, 'self.prog.clients[self.client] = n\n', 'pass\n', A),
 (P, '        LOOP.remove_reader(fd)\n        LOOP.call_later(ACCEPT_PAUSE', '        LOOP.call_later(ACCEPT_PAUSE', A),
 (P, 'LOOP.call_later(ACCEPT_PAUSE, lambda: sk.fileno() == fd and LOOP.add_reader(fd, cb, *a))', 'pass', A),
 (P, 'os.close(self._spare.pop())\n            try:', 'try:', A),
 (P, '            finally:\n                self.spare()', '            finally:\n                pass', A),
 # предел скорости
 (P, 'p.gates = self.prog.gates(self.ex, self.lim, p.i)', 'p.gates = ()', L),
 (P, 'p = (self.new or self.old).popleft()', 'p = (self.old or self.new).popleft()', L),
 (P, '(self.old if p.busy else self.new).append(p)', 'self.old.append(p)', L),
 (P, 'p.repay(n)\n', 'p.lent = None\n', L),
 (P, 'self.lent[0].take(n - self.lent[1])', 'pass', L),
 (P, 'return (r, e) if r and e else', 'return (e,) if r and e else', L),
 (P, 'return (r, e) if r and e else', 'return (r,) if r and e else', L),
 (P, 'g.set_rate(rate)\n        return g', 'return g', L),
 (P, '        for p in [*self.new, *self.old]:\n            p.again()', '        pass', L),
 (P, 'for s in ex.sessions:\n                s.set_gates()', 'pass', L),
 (P, 'room = self.half if self.timer is not None else self.tokens + self.slack', 'room = self.tokens + self.slack', L),
 (P, 'room = max(room, self.tokens + 3 * self.slack)', 'pass', L),
 (P, 'room = max(room, self.tokens + 3 * self.slack)', 'room = 1e9', L),
 # управление
 (P, 'cut = self.cut(gone)', 'cut = 0', C),
 (P, 'a[k] == b[k] for k in ("ip", "port", "user", "password", "mark")', 'a[k] == b[k] for k in ("ip", "port")', C),
 (P, 'a[k] == b[k] for k in ("ip", "port", "user", "password", "mark")', 'a[k] == b[k] for k in a', C),
 (P, 'if x["exit"] not in self.exits or lim is not None and lim not in self.limits:', 'if False:', C),
 (P, 'if len(user) > 255 or len(pw) > 255:', 'if False:', C),
 (P, '''                    failed[str(k[1])] = e.strerror or str(e)
                    log(''', '''                    raise
                    log(''', C),
 (P, 'if ex in exits or s.client in clients or (s.client, s.site) in pairs]', 'if ex in exits or s.client in clients]', C),
 (P, 'if ex in exits or s.client in clients or (s.client, s.site) in pairs]', 'if ex in exits or (s.client, s.site) in pairs]', C),
 (P, '        self.dial.start()\n\n    @property', '        self.dial.start()\n        self.ex.sessions.discard(self)\n\n    @property', C),
 (P, 'or time.monotonic() - self.udp.alive > BEAT_STALE:', 'or False:', C),
 (P, 's.abort()                     # сбросом', 's.close()                     # сбросом', C),
 (P, 'old = os.umask(0o077) ', 'old = os.umask(0) ', C),
 (P, 'while b"\\n" not in buf:', 'while not buf:', C),
 (P, 'for k in [k for k in self.ports if k not in want]:', 'for k in []:', C),
 (P, 'sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\n    import tcpmem', 'import tcpmem_', C),
 (P, 'LOOP.add_signal_handler(signal.SIGHUP, prog.reload)', 'pass', C),
 # адреса и UDP
 (P, 'a.is_unspecified or a.is_loopback', 'a.is_unspecified', N),
 (P, ' or (a.is_private and not p.is_private)', '', N),
 (P, 'if a.version != p.version or', 'if', N),
 (P, 'if ln[16 * i + 14] >= hl and not buf[i * S + 2] and', 'if ln[16 * i + 14] >= hl and', B),
 (P, 'and key[0] == (1 if hl == 10 else 4):', ':', B),
 (P, 'while j < k and buf[j * S + 3:j * S + hl] == key:', 'while j < k:', B),
 (P, 'ia + 16 * i, 1, 0, 0, 0, 0)', 'ia, 1, 0, 0, 0, 0)', B),
 (P, '            while sizes and tot > can:\n                tot -= sizes.pop()', '            pass', B),
 (P, 'g.take(tot - can)                 # взято', 'pass                 # взято', B),
 (P, 'min(pool, key=lambda f: f.at).close()', 'max(pool, key=lambda f: f.at).close()', U),
 (P, '((mine, UDP_CLIENT), (self.flows.values(), UDP_FLOWS))', '((mine, UDP_CLIENT),)', U),
 (P, 'UDP_SHORT if self.n[0] <= 2 and self.n[1] <= 2 else UDP_IDLE', 'UDP_IDLE', U),
 (P, 'if len(self.wait) < UDP_WAIT and self.loop.held + n < UDP_HELD:', 'if self.loop.held + n < UDP_HELD:', U),
 (P, 'if len(self.wait) < UDP_WAIT and self.loop.held + n < UDP_HELD:', 'if len(self.wait) < UDP_WAIT:', U),
 (P, '            self.loop.held -= len(p)\n', '            pass\n', U),
 (P, '''                os.eventfd_write(self.wake, 1)        # остальные''', '''                pass        # остальные''', U),
 (P, 'except Exception:  # noqa: BLE001 — одна', 'except ValueError:  # noqa: BLE001 — одна', U),
 (P, '''            self.unwait()                     # остаётся''', '''            self.close()                     # остаётся''', U),
 # настоящая дорога
 (P, 'key[1] == 127 and key[0] == 1:', 'False:', X),
 (P, 'for k in [k for k in f.conns if (f.src[0], of_key(k)[0]) in pairs]:', 'for k in []:', X),
 (P, 'if f.ex in exits or f.src[0] in clients:', 'if f.ex in exits:', X),
 (P, 'if f.ex in exits or f.src[0] in clients:', 'if f.src[0] in clients:', X),
 (P, '        for p in self.wait:\n            self.put(p)\n', '', X),
 (P, 'self.loop.on(ctl.fileno(), self.on_ctl)', 'pass', X),
 (P, 'if n > 0 and self.tx(fd, tab, n) < 0 and', 'if n > 0 and', X),
 (P, 's.bind(of_key(key))\n            s.connect(f.src)', 's.connect(f.src)', X),
 (P, 'if c.gates[0]:', 'if False:', X),
 (P, 'gates = c.gates[1] if c else f.ex.gates_down(f, key)', 'gates = ()', X),
 (P, '(socket.SOL_IP, IP_MTU_DISCOVER)), 0)', '(socket.SOL_IP, IP_MTU_DISCOVER)), 2)', X),
 # потолок
 (M, 'return max(self.low * LEAST, min(self.low * SHARE, self.low * SAFE - others))', 'return self.low * SHARE', K),
 (M, 'max(self.low * LEAST, min(', 'max(0, min(', K),
 (M, 'if x * n > left:', 'if x * n > left * 2:', K),
 (M, 'INF if m[5] >= m[3] * PRESSED and (sk, 1) in self.tight else m[5]', 'm[5]', K),
 (M, 'most = max(most, buf - self.idle[sk][3] * GENTLE)', 'pass', K),
 (M, 'self.idle[sk][3] = 0', 'pass', K),
 (M, 'if dt >= HOLD:', 'if True:', K),
 (M, 'keep = max(KEEP, x[4] / dt * LAG)', 'keep = KEEP', K),
 (M, 'x[1] = min(x[1], used)', 'x[1] = used', K),
 (M, '(way or used <= buf * EMPTY)', 'way', K),
 (M, 'if size >= was:\n                self._free(sk, way, was)\n            elif', 'if', K),
 (M, 'if mine >= SMALL:\n                big.add(s)', 'pass', K),
 (M, 'self.big.discard(s)', 'pass', K),
 (M, 'self.idle.pop(sk, None)', 'pass', K),
 (M, '(2 if way else 1) if other else 0', '(1 if way else 2) if other else 0', K),
 (M, 'SOON if total > room / 3 else EVERY', 'EVERY', K),
 (M, '(self.cpu() - c0) * DUTY', '0', K),
 (M, '(self.cpu() - c0) * DUTY', '(self.now() - t0) * DUTY', K),
 (M, 'max(lv, L_MIN)', 'lv', K),
 (M, 'if was is None and used <= most / 2 and spare == INF:\n                return', 'pass', K),
 (M, 'max(0, m[4])', 'm[4]', K),
 (M, 'if way and size // 2 <= PLAIN_MAX else []', 'if False else []', K),
 (M, 'if way and size // 2 <= PLAIN_MAX else []', 'if way else []', K),
 (M, 'if way and size // 2 <= PLAIN_MAX else []', 'if size // 2 <= PLAIN_MAX else []', K),
 (M, 'if each < ROOMY and self._set(sk, 0,', 'if False and self._set(sk, 0,', K),
 (M, 'self.fresh += 1', 'pass', K),
 (M, 'self.busy, self.fresh = len(todo), 0', 'self.busy = len(todo)', K),
 (M, 'max(2 * L_MIN, min(KEEP, each / 2))', 'min(KEEP, each / 2)', K),
 (M, 'max(2 * L_MIN, min(KEEP, each / 2))', 'max(2 * L_MIN, each / 2)', K),
 (M, 'size = min(size, buf + self.grant)', 'pass', K),
 (M, 'max(0.0, room - total) / 2 / max(1, hungry)', 'max(0.0, room - total) / 2', K),
 (M, 'if (sk, 0) not in self.tight and buf > self.each and self._set(sk, 0, buf):', 'if False:', K),
 (P, 'self.prog.ceil.open(sk)', 'pass', R),
 (M, 'if low > 0:\n            return low', 'return low', K),
]
def one(i):
    f, a, b, t = MUT[i]
    d = f"/tmp/mut/{i}"; shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(SRC, d, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.md", "docs", "static"))
    p = os.path.join(d, f); s = open(p).read()
    if s.count(a) < 1: return i, "NO SUCH TEXT", t
    open(p, "w").write(s.replace(a, b, 1) if s.count(a) == 1 else s.replace(a, b))
    if t == "none": return i, "skipped", t
    try:
        r = subprocess.run([sys.executable, "-m", "unittest", "-f", f"tests.test_v127_s31e.{t}"], cwd=d, capture_output=True, text=True, timeout=150)
        res = "ALIVE" if r.returncode == 0 else "caught"
        if "SyntaxError" in r.stderr or "IndentationError" in r.stderr: res = "BROKEN " + r.stderr[-200:]
        why = re.findall(r"^(?:FAIL|ERROR): (\S+)", r.stderr, re.M)
    except subprocess.TimeoutExpired:
        res, why = "caught (hang)", []
    shutil.rmtree(d, ignore_errors=True)
    return i, res, f"{t} {','.join(why)}"
ids = [int(x) for x in sys.argv[1:]] or range(len(MUT))
bad = 0
with cf.ThreadPoolExecutor(2) as ex:
    for i, r, w in ex.map(one, ids):
        ok = r.startswith("caught"); bad += not ok and r != "skipped"
        print(i, r, w, "" if ok else MUT[i][1][:90].replace("\n", "⏎"), flush=True)
print("total", len(list(ids)), "not caught", bad)

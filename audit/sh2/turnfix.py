"""Проба исправления Ш2.01, Ш2.02 (не код выпуска): turnfix.py <корень копии> — правит app/socksinput.py копии.
   1. «ряд» (Group.run) — связки логина, открытые, пока хоть одна ждала: недостающая датаграмма — чья-то из них; место переходит только внутри ряда и без срока;
   2. молчит ASSOC_TURN, а другой логин ждёт, — закрыть весь ряд (не старше RUN_LIVE): чей поток не дошёл, неизвестно; их программы откроют заново;
   3. поток, от которого отказались, ещё в дороге: TURN_HOLD секунд адрес «под сомнением» — другому логину не отвечаем, незнакомый порт не берём;
   4. порт, молчавший дольше REUSE, — новый поток, если логин ждёт датаграмму; ждёт другой логин — непонятно, чей: не берём, сопоставление прочь;
   5. порт остаётся за логином GONE_SECS с последней датаграммы, а не с конца связки."""
import sys
p = sys.argv[1] + "/app/socksinput.py"; s = open(p).read()
def r(a, b, n=1):
    global s
    assert s.count(a) == n, (s.count(a), a); s = s.replace(a, b)
r("class Turn:\n", "TURN_HOLD = 1.0\nRUN_LIVE = 15.0\nREUSE = 30.0\n\n\nclass Turn:\n")
i = s.index("class Group:"); j = s.index("def __init__", i); k = s.index("\n\n", j)
sl = s.index("__slots__ = (", i); s = s[:sl] + '__slots__ = ("run", ' + s[sl + len("__slots__ = ("):]
k = s.index("\n\n", s.index("def __init__", i)); s = s[:k] + "\n        self.run: set = set()" + s[k:]
r("        self.gone: dict[tuple, tuple] = {} ", "        self.doubt: dict[str, dict] = {}              # адрес → логин → до какого времени его поток может быть в дороге\n        self.gone: dict[tuple, tuple] = {} ")
r("    def do_assoc(self, s: Session, cport: int) -> None:\n", '''    def _doubt(self, ip: str, login: str, now: float) -> float:
        d = self.doubt.get(ip)
        if not d:
            return 0.0
        for k in [k for k, v in d.items() if v <= now]:
            del d[k]
        if not d:
            del self.doubt[ip]
        return max((v for k, v in d.items() if k != login), default=0.0)

    def do_assoc(self, s: Session, cport: int) -> None:
''')
r("if cport == 0 and (s.ip in self.turns or self._others(s.ip, s.user.login)):", "if cport == 0 and (s.ip in self.turns or self._others(s.ip, s.user.login) or self._doubt(s.ip, s.user.login, time.monotonic())):")
r('''                others = self._others(ip, s.user.login)
                if not others:
''', '''                others = self._others(ip, s.user.login)
                now = time.monotonic()
                hold = self._doubt(ip, s.user.login, now)
                if not others and hold:
                    t.timer = self.loop.call_later(hold - now + 0.001, self._turn, ip)
                    return
                if not others:
''')
r('''                for a in late:
                    if a.spare:
                        self._unspare(a)
                    else:
                        a.sess.close()
''', '''                for g in {a.group for a in late}:
                    for x in [x for x in g.run if x in g.assocs and now - x.at < RUN_LIVE]:
                        x.sess.close()
                for a in late:
                    if a in self.waiting.get(ip, ()):
                        if a.spare:
                            self._unspare(a)
                        else:
                            a.sess.close()
                    self.doubt.setdefault(ip, {})[a.user.login] = now + TURN_HOLD
''')
r("            g.assocs.add(a)\n            a.group = g\n", "            if not any(x.group is g for x in self.waiting.get(s.ip, ())):\n                g.run = set()\n            g.run.add(a)\n            g.assocs.add(a)\n            a.group = g\n")
r('''        if out is not None:
            out.close()
        a.user.assocs.discard(a)
''', '''        if out is not None:
            out.close()
            if a.cport == 0:
                self.doubt.setdefault(a.cip, {})[a.user.login] = time.monotonic() + TURN_HOLD
        a.user.assocs.discard(a)
''')
r("x = max((x for x in g.assocs if x.out is None and x.at + ASSOC_TURN > now), key=lambda x: x.at, default=None)", "x = max((x for x in g.run if x in g.assocs and x.out is None), key=lambda x: x.at, default=None)")
r('''        for x in [x for x in self.waiting.get(ip, ()) if x.spare and x.at + ASSOC_TURN <= now]:
            self._unspare(x)
''', "")
r("if len({x.user.login for x in free}) > 1 or (was and", "if len({x.user.login for x in free}) > 1 or self._doubt(ip, free[0].user.login, now) or (was and")
r("self.gone[b.key] = (b.user.login, now + GONE_SECS) ", "self.gone[b.key] = (b.user.login, max(now, b.seen + GONE_SECS)) ")
r("        while self.gone[k := next(iter(self.gone))][1] <= now:\n            del self.gone[k]\n", "        while self.gone and self.gone[k := next(iter(self.gone))][1] <= now:\n            del self.gone[k]\n")
r('''            b = self.binds.get(key)
            if b is None:
                b = self._bind(''', '''            b = self.binds.get(key)
            if b is not None and now - b.seen > REUSE and (w := [x for x in self.waiting.get(key[0], ()) if x.cport == 0]):
                own = all(x.user.login == b.user.login for x in w)
                self._drop_bind(b)
                b = None
                if not own:
                    self.st["udp_ambiguous"] += 1
                    self.st["udp_drop"] += 1
                    continue
            if b is None:
                b = self._bind(''')
open(p, "w").write(s)

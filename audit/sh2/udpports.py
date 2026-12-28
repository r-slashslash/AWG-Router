"""Проба 2 исправления Ш2.01, Ш2.02, Ш2.12 (не код выпуска): второму логину с того же адреса — свой порт UDP.
   udpports.py <корень копии>: порт P остаётся первому логину адреса; другим логинам, пока первый жив, ответ на UDP ASSOCIATE называет порт из
   запаса (P+1 … P+EXTRA). Логин датаграммы виден по порту, на который она пришла: ни очереди, ни «непонятно чья». Портов не хватило — прежняя очередь."""
import sys
root = sys.argv[1]; p = root + "/app/socksinput.py"; s = open(p).read()
def r(a, b, n=1):
    global s
    assert s.count(a) == n, (s.count(a), a); s = s.replace(a, b)
r("def listen_sockets(port: int, host: str = \"::\") -> list[socket.socket]:", "EXTRA = 8\nPORT_KEEP = 600.0\n\n\ndef listen_sockets(port: int, host: str = \"::\") -> list[socket.socket]:")
r('''            raise
        return listen_sockets(port, "0.0.0.0")
    return out
''', '''            raise
        return listen_sockets(port, "0.0.0.0")
    for n in range(1, EXTRA + 1):
        try:
            out.append(_listener(socket.SOCK_DGRAM, host, port + n))
        except OSError:
            pass
    return out
''')
# связка и сопоставление знают свой сокет UDP
r('''__slots__ = ("sess", "user", "cip", "cport", "out", "bind", "group", "used", "at", "spare")''', '''__slots__ = ("sess", "user", "cip", "cport", "out", "bind", "group", "used", "at", "spare", "udp")''')
r("        self.gone: dict[tuple, tuple] = {} ", "        self.where: dict[str, dict] = {}              # адрес клиента → логин → [сокет UDP, до какого времени он за ним]\n        self.gone: dict[tuple, tuple] = {} ")
r('''    def _others(self, ip: str, login: str) -> list[Assoc]:
''', '''    def _port_for(self, ip: str, login: str) -> socket.socket:
        """Сокет UDP этого логина на этом адресе: прежний; иначе первый, который не занят другим логином; все заняты — главный."""
        now = time.monotonic()
        d = self.where.setdefault(ip, {})
        for k in [k for k, v in d.items() if v[1] <= now and (k, ip) not in self.groups]:
            del d[k]
        main = [x for x in self.udp if self.tcp and x.getsockname()[1] == self.tcp[0].getsockname()[1]] or self.udp[:1]
        order = main + sorted((x for x in self.udp if x not in main), key=lambda x: x.getsockname()[1])
        v = d.get(login)
        if v is None or v[0] not in self.udp:
            busy = {id(x[0]) for x in d.values()}
            v = d[login] = [next((x for x in order if id(x) not in busy), order[0]), 0.0]
        v[1] = now + PORT_KEEP
        return v[0]

    def _others(self, ip: str, login: str) -> list[Assoc]:
''')
r('''        return [a for a in self.waiting.get(ip, ()) if a.cport == 0 and a.user.login != login]
''', '''        w = self.waiting.get(ip)
        if not w:
            return []
        my = self._port_for(ip, login)
        return [a for a in w if a.cport == 0 and a.user.login != login and a.udp is my]
''')
r('''if cport == 0 and (s.ip in self.turns or self._others(s.ip, s.user.login)):''', '''if cport == 0 and self.udp and (s.ip in self.turns or self._others(s.ip, s.user.login)):''')
r('''        s.assoc = a
        u.assocs.add(a)
        if cport == 0:
''', '''        s.assoc = a
        u.assocs.add(a)
        a.udp = self._port_for(s.ip, u.login)
        if cport == 0:
''')
r('''            uport = next((p for p in self.ports(self.udp) if p == lport), self.ports(self.udp)[0])
''', '''            uport = a.udp.getsockname()[1]
''')
# датаграмма — только связкам своего сокета; сопоставление — порт клиента И наш порт (NAT может дать один внешний порт двум)
r('''        w = self.waiting.get(ip)
        if not w:
            return None
        a = next(''', '''        w = [x for x in self.waiting.get(ip, ()) if x.udp is udp]
        if not w:
            return None
        a = next(''')
r('''            key = _akey(addr)
            b = self.binds.get(key)
''', '''            key = (*_akey(addr), udp.fileno())
            b = self.binds.get(key)
''')
open(p, "w").write(s)
p = root + "/app/socksbox.py"; s = open(p).read()
r('''    return stats.get("tcp") == [int(port)] and stats.get("udp") == [int(port)]''', '''    return stats.get("tcp") == [int(port)] and int(port) in (stats.get("udp") or [])''')
open(p, "w").write(s)

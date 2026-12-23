"""Счётчики одного класса очереди tc — прямо у ядра, без программы tc (этап 3.2, часть 3б). Только чтение и только стандартная
библиотека; сокет — уже в сети сервера (engine.spare.sock_in).

Зачем не `tc -s class show`: предел скорости клиента на двух протоколах делится раз в секунду (engine/split.py), а программа каждый раз
читает все классы интерфейса — на тысяче клиентов это десятки миллисекунд процессора в секунду; один класс у ядра — микросекунды."""
from __future__ import annotations

import os
import socket
import struct

from .nftread import NLMSG_ERROR, NLM_F_REQUEST, _attr, _attrs

NETLINK_ROUTE = 0
GETLINK, GETTCLASS = 18, 42                 # RTM_GETLINK, RTM_GETTCLASS
NLM_F_ECHO = 8                              # без него ответ о классе ядро отдаёт только подписчикам
IFLA_IFNAME = 3
STATS2, BASIC, QUEUE = 7, 1, 3              # TCA_STATS2: TCA_STATS_BASIC, TCA_STATS_QUEUE
WAIT = 2.0


class Reader:
    """Одно соединение с ядром. Нет интерфейса, класса или права — None: спрашивающий решает сам."""

    def __init__(self, sk: socket.socket):
        self.sk, self.seq, self.index = sk, 0, {}
        sk.settimeout(WAIT)

    def close(self) -> None:
        self.sk.close()

    def _ask(self, kind: int, flags: int, body: bytes) -> bytes:
        """Тело первого ответа ядра."""
        self.seq += 1
        self.sk.send(struct.pack("=IHHII", 16 + len(body), kind, NLM_F_REQUEST | flags, self.seq, 0) + body)
        while True:
            b, i = self.sk.recv(1 << 16), 0
            while i + 16 <= len(b):
                n, what, _, seq, _ = struct.unpack_from("=IHHII", b, i)
                if n < 16:
                    raise OSError("bad netlink answer")
                if seq == self.seq:
                    if what == NLMSG_ERROR:
                        e = -struct.unpack_from("=i", b, i + 16)[0]
                        raise OSError(e, os.strerror(e))
                    return b[i + 16:i + n]
                i += (n + 3) & ~3

    def _index(self, dev: str) -> int:
        got = self._ask(GETLINK, 0, struct.pack("=BxHiII", 0, 0, 0, 0, 0) + _attr(IFLA_IFNAME, dev.encode() + b"\0"))
        return struct.unpack_from("=i", got, 4)[0]

    def stat(self, dev: str, classid: int) -> tuple[int, int, int] | None:
        """(сколько байт прошло через класс, сколько ждёт сейчас, сколько пакетов выброшено). Интерфейс сделали заново — его номер
        спрашивается ещё раз."""
        for fresh in (dev not in self.index, True):
            try:
                if fresh:
                    self.index[dev] = self._index(dev)
                got = self._ask(GETTCLASS, NLM_F_ECHO, struct.pack("=BxxxiIII", 0, self.index[dev], classid, 0, 0))
                st = dict(_attrs(dict(_attrs(got[20:]))[STATS2]))
                return struct.unpack_from("=Q", st[BASIC])[0], *struct.unpack_from("=xxxxII", st[QUEUE])
            except (OSError, LookupError, struct.error):
                self.index.pop(dev, None)
                if fresh:
                    return None
        return None

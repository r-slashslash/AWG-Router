"""Счётчики и размеры списков nftables (Щ2.11) и метки соединения в conntrack (Щ2.12) — прямо у ядра, без программы nft (решения Щ,
часть 2). Только стандартная библиотека, из панели не импортирует ничего: читает программа выходов SOCKS5 (socksout.py), она живёт в
той же сети, что и правила.

Зачем не nft: пока правило с пределом скорости делят ядро и программа, смотреть надо раз в секунду, а `nft list` при каждом запуске
перечитывает и списки сетей — на сотне тысяч строк это доли секунды процессора."""
from __future__ import annotations

import os
import socket
import struct

NETLINK_NETFILTER, NLM_F_REQUEST, NLM_F_DUMP = 12, 1, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
NFT = 10 << 8                             # NFNL_SUBSYS_NFTABLES
NEWSETELEM, GETSETELEM, NEWOBJ, GETOBJ = NFT | 12, NFT | 13, NFT | 18, NFT | 19
OBJ_TABLE, OBJ_NAME, OBJ_TYPE, OBJ_DATA = 1, 2, 3, 4
COUNTER, COUNTER_BYTES = 1, 1             # NFT_OBJECT_COUNTER, NFTA_COUNTER_BYTES
ELEM_TABLE, ELEM_SET, ELEM_LIST = 1, 2, 3
CT_GET = 1 << 8 | 1                       # NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET
CT_ORIG, CT_LABELS, CT_IP, CT_PROTO = 1, 22, 1, 2
RULES = 64                                # метки 0…63 — номера правил (config.RULE_DEFAULT_SLOT), дальше — ограничения скорости
NESTED = 0x8000
WAIT = 2.0


def _attr(kind: int, data: bytes) -> bytes:
    return struct.pack("=HH", len(data) + 4, kind) + data + bytes(-len(data) % 4)


def _attrs(b: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i + 4 <= len(b):
        n, kind = struct.unpack_from("=HH", b, i)
        if n < 4:
            break
        out.append((kind & 0x3FFF, b[i + 4:i + n]))
        i += (n + 3) & ~3
    return out


class Reader:
    """Одно соединение с ядром. Нет таблицы, счётчика или права — None: спрашивающий решает сам."""

    def __init__(self, table: str = ""):
        self.table, self.seq = table.encode() + b"\0", 0
        self.sk = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, NETLINK_NETFILTER)
        self.sk.bind((0, 0))
        self.sk.settimeout(WAIT)

    def close(self) -> None:
        self.sk.close()

    def _ask(self, kind: int, flags: int, body: bytes, family: int = socket.AF_INET) -> list[bytes]:
        """Ответы ядра: тело каждого сообщения без заголовков."""
        self.seq += 1
        msg = struct.pack("=BBH", family, 0, 0) + body
        self.sk.send(struct.pack("=IHHII", 16 + len(msg), kind, NLM_F_REQUEST | flags, self.seq, 0) + msg)
        out = []
        while True:
            b, i = self.sk.recv(1 << 18), 0
            while i + 16 <= len(b):
                n, what, _, seq, _ = struct.unpack_from("=IHHII", b, i)
                if n < 16:
                    raise OSError("bad netlink answer")
                if seq == self.seq:                       # поздний ответ на прошлый вопрос — мимо
                    if what == NLMSG_DONE:
                        return out
                    if what == NLMSG_ERROR:
                        e = -struct.unpack_from("=i", b, i + 16)[0]
                        raise OSError(e, os.strerror(e))
                    out.append(b[i + 20:i + n])
                    if not flags & NLM_F_DUMP:
                        return out
                i += (n + 3) & ~3

    def counter(self, name: str) -> int | None:
        """Сколько байт насчитал именованный счётчик."""
        try:
            got = self._ask(GETOBJ, 0, _attr(OBJ_TABLE, self.table) + _attr(OBJ_NAME, name.encode() + b"\0")
                            + _attr(OBJ_TYPE, struct.pack("!I", COUNTER)))
            return int.from_bytes(dict(_attrs(dict(_attrs(got[0]))[OBJ_DATA]))[COUNTER_BYTES], "big")
        except (OSError, LookupError):
            return None

    def count(self, name: str) -> int | None:
        """Сколько строк в списке (set); просроченные ядро не отдаёт."""
        try:
            got = self._ask(GETSETELEM, NLM_F_DUMP, _attr(ELEM_TABLE, self.table) + _attr(ELEM_SET, name.encode() + b"\0"))
            return sum(len(_attrs(v)) for b in got for k, v in _attrs(b) if k == ELEM_LIST)
        except OSError:
            return None

    def rule(self, src: str, sport: int, dst: str, dport: int, proto: int = socket.IPPROTO_UDP) -> int | None:
        """Номер правила, по которому идёт соединение клиента: меньшая из меток, как считает таблица трафика по правилам."""
        fam = socket.AF_INET6 if ":" in src else socket.AF_INET
        a, b = (3, 4) if fam == socket.AF_INET6 else (1, 2)
        try:
            tup = (_attr(CT_IP | NESTED, _attr(a, socket.inet_pton(fam, src)) + _attr(b, socket.inet_pton(fam, dst)))
                   + _attr(CT_PROTO | NESTED, _attr(1, bytes([proto])) + _attr(2, struct.pack("!H", sport)) + _attr(3, struct.pack("!H", dport))))
            got = self._ask(CT_GET, 0, _attr(CT_ORIG | NESTED, tup), fam)
            bits = int.from_bytes(dict(_attrs(got[0]))[CT_LABELS], "little") & (1 << RULES) - 1
        except (OSError, LookupError):
            return None
        return (bits & -bits).bit_length() - 1 if bits else None

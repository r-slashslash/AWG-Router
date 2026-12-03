"""Запись адресов в набор nftables через netlink (nf_tables) — без программы nft. Только стандартная библиотека, без
импорта панели: модуль берёт dnsproxy.py (набор «фильтра по DNS»).

Зачем (Л8.09): программа nft перед любой командой с элементами набора скачивает из ядра элементы всех интервальных
наборов (в nftables до сих пор так — NFT_CACHE_SETELEM_MAYBE, bugzilla.netfilter.org 1735), то есть все списки сетей
таблицы панели. Со списком на ~100 тысяч сетей запись одного адреса шла 0,4 с в песочнице и 1,3–1,8 с на 1 vCPU — дольше,
чем ответ DNS ждёт записи (SET_WAIT), и первое соединение к новому сайту из правила шло по «По умолчанию», с «Напрямую» —
мимо выхода. Здесь одна транзакция netlink — доли миллисекунды при любых списках.

Транзакция та же, что у nft (`Proxy._nft_tx`): «add со сроком 1 с → delete → add со сроком» в одном пакете
(NFNL_MSG_BATCH_BEGIN … END): ядро применяет её целиком или не применяет, адрес ни на миг не пропадает из набора, а
срок того, что уже был в наборе, правда меняется (повторный add срок не продлевает, Е2).

Формат — linux/netfilter/nf_tables.h и nfnetlink.h: nlmsghdr, nfgenmsg (семейство, версия, res_id в порядке сети),
затем атрибуты (длина, тип, данные с выравниванием на 4); вложенные — с флагом NLA_F_NESTED.
"""
from __future__ import annotations

import errno
import os
import socket
import struct

NETLINK_NETFILTER = 12
NFNL_SUBSYS_NFTABLES = 10
NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END = 0x10, 0x11
NFT_MSG_NEWSETELEM, NFT_MSG_DELSETELEM = 12, 14
NLM_F_REQUEST, NLM_F_ACK, NLM_F_CREATE = 0x1, 0x4, 0x400
NLMSG_ERROR = 2
NLA_F_NESTED = 0x8000
NFPROTO_UNSPEC, NFPROTO_IPV4 = 0, 2
NFTA_SET_ELEM_LIST_TABLE, NFTA_SET_ELEM_LIST_SET, NFTA_SET_ELEM_LIST_ELEMENTS = 1, 2, 3
NFTA_LIST_ELEM = 1
NFTA_SET_ELEM_KEY, NFTA_SET_ELEM_TIMEOUT = 1, 4
NFTA_DATA_VALUE = 1
PER_MSG = 1000              # адресов в одном сообщении: длина вложенного атрибута — 16 бит (~2300 адресов)
SNDBUF = 32 << 20           # пакет resync в 200 000 адресов — ~17 МБ (ядро урежет до net.core.wmem_max)


def _attr(t: int, data: bytes) -> bytes:
    a = struct.pack("=HH", 4 + len(data), t) + data
    return a + b"\x00" * (-len(a) % 4)


def _nest(t: int, data: bytes) -> bytes:
    return _attr(t | NLA_F_NESTED, data)


def _msg(mtype: int, flags: int, seq: int, family: int, res_id: int, payload: bytes) -> bytes:
    body = struct.pack("!BBH", family, 0, res_id) + payload
    return struct.pack("=IHHII", 16 + len(body), mtype, flags, seq, 0) + body


def _elements(addrs: list[str], timeout_s: int | None) -> bytes:
    out = []
    for a in addrs:
        e = _nest(NFTA_SET_ELEM_KEY, _attr(NFTA_DATA_VALUE, socket.inet_aton(a)))
        if timeout_s is not None:
            e += _attr(NFTA_SET_ELEM_TIMEOUT, struct.pack("!Q", int(timeout_s) * 1000))
        out.append(_nest(NFTA_LIST_ELEM, e))
    return b"".join(out)


def _setelem(op: int, seq: int, table: str, name: str, elems: bytes) -> bytes:
    flags = NLM_F_REQUEST | NLM_F_ACK | (NLM_F_CREATE if op == NFT_MSG_NEWSETELEM else 0)
    payload = (_attr(NFTA_SET_ELEM_LIST_TABLE, table.encode() + b"\x00")
               + _attr(NFTA_SET_ELEM_LIST_SET, name.encode() + b"\x00")
               + _nest(NFTA_SET_ELEM_LIST_ELEMENTS, elems))
    return _msg((NFNL_SUBSYS_NFTABLES << 8) | op, flags, seq, NFPROTO_IPV4, 0, payload)


def batch(table: str, name: str, items: list[tuple[str, int]]) -> tuple[bytes, list[int]]:
    """Пакет транзакции «add 1 с → delete → add со сроком» → (байты, номера сообщений, на которые ждём ответ)."""
    seq, out, want = 1, [_msg(NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, 0, NFPROTO_UNSPEC, NFNL_SUBSYS_NFTABLES, b"")], []
    for i in range(0, len(items), PER_MSG):
        part = items[i:i + PER_MSG]
        addrs = [a for a, _t in part]
        for op, elems in ((NFT_MSG_NEWSETELEM, _elements(addrs, 1)), (NFT_MSG_DELSETELEM, _elements(addrs, None))):
            out.append(_setelem(op, seq, table, name, elems))
            want.append(seq)
            seq += 1
        # срок у адресов свой: сообщения по одному сроку (у пачки DNS сроки почти всегда одинаковые)
        by_t: dict[int, list[str]] = {}
        for a, t in part:
            by_t.setdefault(max(1, int(t)), []).append(a)
        for t, group in by_t.items():
            out.append(_setelem(NFT_MSG_NEWSETELEM, seq, table, name, _elements(group, t)))
            want.append(seq)
            seq += 1
    out.append(_msg(NFNL_MSG_BATCH_END, NLM_F_REQUEST, seq, NFPROTO_UNSPEC, NFNL_SUBSYS_NFTABLES, b""))
    return b"".join(out), want


def write(table: str, name: str, items: list[tuple[str, int]], timeout: float = 10.0) -> str:
    """Адреса (адрес, срок в с) — в набор одной транзакцией. → "" или текст ошибки — с теми же словами, что у nft там,
    где по ним решают (`No such file or directory` — набора нет, `Message too long` — пакет больше net.core.wmem_max:
    dnsproxy.py тогда делит пачку). OSError при открытии сокета — наружу (тогда dnsproxy.py пишет программой nft)."""
    if not items:
        return ""
    data, want = batch(table, name, items)
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    try:
        for opt in (32, socket.SO_SNDBUF):            # SO_SNDBUFFORCE (нужен CAP_NET_ADMIN), иначе обычный предел
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, SNDBUF)
                break
            except OSError:
                continue
        s.bind((0, 0))
        s.settimeout(timeout)
        try:
            s.send(data)
        except OSError as e:
            if e.errno == errno.EMSGSIZE:
                return "Message too long (net.core.wmem_max)"
            return os.strerror(e.errno or errno.EIO)
        left, err = set(want), ""
        while left:
            try:
                buf = s.recv(65536)
            except socket.timeout:
                return err or "netlink: no answer"
            p = 0
            while p + 16 <= len(buf):
                ln, mtype, _fl, seq, _pid = struct.unpack_from("=IHHII", buf, p)
                if ln < 16:
                    break
                if mtype == NLMSG_ERROR and p + 20 <= len(buf):
                    code = struct.unpack_from("=i", buf, p + 16)[0]
                    left.discard(seq)
                    if code and not err:
                        err = os.strerror(-code)
                p += (ln + 3) & ~3
            if err:
                return err                       # транзакция не применена целиком; остальные ответы не нужны
        return ""
    finally:
        s.close()

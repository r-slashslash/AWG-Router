"""Обрыв соединений, у которых сменился путь (1.25.0): записи conntrack клиентов, чей выход или адрес поменяли вручную.

Запускается в сети сервера AWG: `nsenter -t PID -n -- python3 ctflush.py`, задание — JSON на stdin:
    {"clients": {IP клиента: {"old": путь, "new": путь}}, "lists": {id списка: [сети]}, "skip": [сети],
     "quic": [IP клиентов, у которых поменялись правила по доменам], "marks": [метки выходов], "who": [IP клиентов], "tell": [IP]}
или {"subnets": [сети]} — все записи отправителей из этих сетей (1.27.0: вход AmneziaWG сменил устройство — страж
маршрутизатора встал или снят, и прежняя подмена адреса в записях соединений клиентов уже неверна); с "nonat": true —
только записи без подмены адреса (новый маршрутизатор: пересылал без правил, Ф1-02); с "dport": порт — только записи
к этому порту (DNS клиентов, когда сменился тот, кто отвечает, Ч1б.03: остальные соединения живут); с "marks" и "nat" — только
шедшие через эти выходы (панель ушла, этап 3.1, часть 3г): по метке и по адресу туннеля, которым подменён адрес клиента;
или {"ways": {"pols": [путь, …], "who": {IP клиента: номер пути}, "live": {метка: адрес туннеля}, "marks": [метки всех выходов],
"tunnels": [адреса туннелей], "tell": [IP]}, "lists", "skip"} — записи, которые правила ведут теперь не той дорогой, под какую подменён
их адрес: выход упал или вернулся (этап 3.1, часть 5; strayed); об удалённых TCP клиентов "tell" — в ответе, "gone": [[IP, сайт], …];
или {"stray": [IP клиентов], "marks": [метки работающих выходов SOCKS5], "skip"} — записи UDP, которые завёл пакет, пришедший в
сокет программы выходов SOCKS5 перед самым её обрывом (Щ1.05; orphans);
или {"to": [[адрес, порт], …]} — записи UDP к этим адресам и портам: перенаправление порта на них сменилось (этап 4 1.27.0, app/inaddr.py);
или {"from": [[адрес, порт], …]} — записи UDP, начатые с этих адресов и портов самого сервера: обратный выход стучится теперь с другого адреса.
путь — {"rules": [[[id списков], выход], …] (правила по адресам по порядку), "default": выход}; выход — строка
настроек («up:id», «direct@адрес», «block», балансировка). Запись conntrack клиента (адрес отправителя — клиент) к
адресу, для которого первое совпавшее правило (или «По умолчанию») ведёт теперь в другое место, удаляется: следующий
пакет соединения идёт новым путём уже без прежней подмены адреса, сайт отвечает сбросом, и приложение подключается
заново. Остальные соединения клиента не трогаются. Решения QUIC по имени сайта (ct mark с QUIC_CT_BIT) у клиентов из
"quic" удаляются все: по адресу не видно, к какому правилу по доменам они относились. "names" в новом пути — куда ведут его правила по
доменам, когда они сменились (Я1а.04): веб-соединение мимо посредника (TCP 80 и 443, адрес сайта не подменён), начатое до первого такого
правила, шло бы прежним путём, пока не кончится, — и оно удаляется, если хоть одно из них ведёт не туда, куда оно шло; об удалённых TCP
клиентов "tell" — в ответе, "gone". У клиентов из "who" — записи, чья
метка соединения — выход из "marks" (его месячный лимит кончился, Ш2.11): балансировка и QUIC по имени держат выход у самого
соединения. "behind": [[сеть, IP клиента], …] рядом с любым из заданий о клиентах — сети за ними (behind.py): соединения из такой сети — его.

Без iproute2 и conntrack-tools: netlink (NETLINK_NETFILTER, ctnetlink) из стандартной библиотеки.
Печатает JSON: {"seen": записей клиентов, "deleted": удалено}."""
from __future__ import annotations

import bisect
import ipaddress
import json
import socket
import struct
import sys

try:                                    # в панели и тестах — пакет app, у запущенного файла — файлы рядом
    from .behind import Behind
except ImportError:
    from behind import Behind  # type: ignore[no-redef]

NETLINK_NETFILTER = 12
NFNL_SUBSYS_CTNETLINK = 1
IPCTNL_MSG_CT_GET, IPCTNL_MSG_CT_DELETE = 1, 2
NLM_F_REQUEST, NLM_F_ACK, NLM_F_DUMP = 0x1, 0x4, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
NLA_F_NESTED, NLA_TYPE_MASK = 0x8000, 0x3FFF
CTA_TUPLE_ORIG, CTA_TUPLE_REPLY, CTA_MARK, CTA_ID, CTA_ZONE = 1, 2, 8, 12, 18
CTA_TUPLE_IP, CTA_TUPLE_PROTO = 1, 2
CTA_IP_V4_SRC, CTA_IP_V4_DST = 1, 2
KEEP, DIRECT, VIA, BALANCED = "-", "direct", "=", "bal="       # дорога в задании "ways" (strayed)
CTA_PROTO_NUM, CTA_PROTO_SRC_PORT, CTA_PROTO_DST_PORT = 1, 2, 3
QUIC_CT_BIT = 0x40000000
WEB = (80, 443)                 # порты, которые правила по доменам ведут к посреднику


def attrs(data: bytes) -> dict[int, bytes]:
    """Атрибуты netlink: {тип: байты}; вложенные остаются байтами (разбор — снова attrs)."""
    out, i = {}, 0
    while i + 4 <= len(data):
        ln, typ = struct.unpack_from("=HH", data, i)
        if ln < 4:
            break
        out[typ & NLA_TYPE_MASK] = data[i + 4:i + ln]
        i += (ln + 3) & ~3
    return out


def raw_attr(data: bytes, want: int) -> bytes | None:
    """Атрибут целиком (с заголовком) — для запроса на удаление (кортеж записи как есть)."""
    i = 0
    while i + 4 <= len(data):
        ln, typ = struct.unpack_from("=HH", data, i)
        if ln < 4:
            break
        if typ & NLA_TYPE_MASK == want:
            return data[i:i + ((ln + 3) & ~3)]
        i += (ln + 3) & ~3
    return None


def entry(payload: bytes, want=None, to=None) -> dict | None:
    """Сообщение ctnetlink (после nfgenmsg) → {"src", "dst", "proto", "sport", "dport", "mark", "tuple", "extra"}. want — адреса
    клиентов, чьи записи нужны: запись другого отправителя — None сразу после адреса, без разбора остального (в таблице
    сервера сотни тысяч чужих соединений: Docker, сайты, другие программы — их в памяти не держим). to — то же по адресу, куда шли."""
    a = attrs(payload)
    orig = a.get(CTA_TUPLE_ORIG)
    if orig is None:
        return None
    t = attrs(orig)
    ip = attrs(t.get(CTA_TUPLE_IP, b""))
    if CTA_IP_V4_SRC not in ip or CTA_IP_V4_DST not in ip:
        return None
    src = socket.inet_ntoa(ip[CTA_IP_V4_SRC])
    if want is not None and src not in want or to is not None and socket.inet_ntoa(ip[CTA_IP_V4_DST]) not in to:
        return None
    pr = attrs(t.get(CTA_TUPLE_PROTO, b""))
    proto = pr.get(CTA_PROTO_NUM, b"\0")[0]
    sport, dport = (struct.unpack("!H", pr[x])[0] if x in pr else 0 for x in (CTA_PROTO_SRC_PORT, CTA_PROTO_DST_PORT))
    mark = struct.unpack("!I", a[CTA_MARK])[0] if len(a.get(CTA_MARK, b"")) == 4 else 0
    extra = b"".join(x for x in (raw_attr(payload, CTA_ZONE), raw_attr(payload, CTA_ID)) if x)
    # куда придёт ответ: без подмены адреса отправителя — на сам адрес клиента (Ф1-02, "nonat")
    rip = attrs(attrs(a.get(CTA_TUPLE_REPLY, b"")).get(CTA_TUPLE_IP, b""))
    rdst = socket.inet_ntoa(rip[CTA_IP_V4_DST]) if len(rip.get(CTA_IP_V4_DST, b"")) == 4 else None
    rsrc = socket.inet_ntoa(rip[CTA_IP_V4_SRC]) if len(rip.get(CTA_IP_V4_SRC, b"")) == 4 else None
    return {"src": src, "dst": socket.inet_ntoa(ip[CTA_IP_V4_DST]), "proto": proto, "rdst": rdst, "rsrc": rsrc,
            "sport": sport, "dport": dport, "mark": mark, "tuple": raw_attr(payload, CTA_TUPLE_ORIG), "extra": extra}


def _msg(typ: int, flags: int, seq: int, body: bytes) -> bytes:
    nfgen = struct.pack("=BBH", socket.AF_INET, 0, 0)
    return struct.pack("=IHHII", 16 + len(nfgen) + len(body), (NFNL_SUBSYS_CTNETLINK << 8) | typ, flags, seq, 0) \
        + nfgen + body


def messages(data: bytes):
    """Сообщения netlink в ответе: (тип, флаги, полезная нагрузка после nfgenmsg)."""
    i = 0
    while i + 16 <= len(data):
        ln, typ, flags, _, _ = struct.unpack_from("=IHHII", data, i)
        if ln < 16:
            break
        yield typ, flags, data[i + 16:i + ln]
        i += (ln + 3) & ~3


def dump(sock: socket.socket, want=None, to=None) -> list[dict]:
    """Все записи conntrack (want — только записи этих отправителей, to — только к этим адресам, см. entry)."""
    sock.send(_msg(IPCTNL_MSG_CT_GET, NLM_F_REQUEST | NLM_F_DUMP, 1, b""))
    out = []
    while True:
        data = sock.recv(1 << 20)
        if not data:
            break
        for typ, _, body in messages(data):
            if typ == NLMSG_DONE:
                return out
            if typ == NLMSG_ERROR:
                err = struct.unpack_from("=i", body, 0)[0] if len(body) >= 4 else 0
                if err:
                    raise OSError(-err, "ctnetlink dump")
                continue
            e = entry(body[4:], want, to)
            if e:
                out.append(e)
    return out


class Nets:
    """Списки сетей → поиск адреса за O(log n): отсортированные и слитые промежутки."""

    def __init__(self, cidrs):
        spans = []
        for c in cidrs:
            try:
                n = ipaddress.IPv4Network(str(c), strict=False)
            except ValueError:
                continue
            spans.append((int(n.network_address), int(n.broadcast_address)))
        spans.sort()
        self.lo, self.hi = [], []
        for a, b in spans:
            if self.hi and a <= self.hi[-1] + 1:
                self.hi[-1] = max(self.hi[-1], b)
            else:
                self.lo.append(a)
                self.hi.append(b)

    def __contains__(self, ip: int) -> bool:
        i = bisect.bisect_right(self.lo, ip) - 1
        return i >= 0 and ip <= self.hi[i]


class SrcIn:
    """Отправитель — в одной из сетей (для entry: `src in want`, отбор ещё до разбора записи)."""

    def __init__(self, cidrs):
        self.nets = Nets(cidrs)

    def __contains__(self, src: str) -> bool:
        try:
            return int(ipaddress.IPv4Address(src)) in self.nets
        except ValueError:
            return False


class Of:
    """Отправитель — один из этих клиентов или из сети за ним (для entry, как SrcIn)."""

    def __init__(self, ips, own: Behind):
        self.ips, self.own = frozenset(ips), own

    def __contains__(self, src: str) -> bool:
        return self.own.client(src) in self.ips


def who_of(e: dict) -> str:
    """Чья это запись: адрес клиента; из сети за ним — его же (mine)."""
    return e.get("who") or e["src"]


def path_of(pol: dict, nets: dict[str, Nets], ip: int) -> str:
    """Куда ведёт адрес по правилам пути (первое совпавшее, иначе «По умолчанию»)."""
    for lids, out in pol.get("rules") or []:
        if any(lid in nets and ip in nets[lid] for lid in lids):
            return str(out)
    return str(pol.get("default"))


def changed(job: dict, entries: list[dict]) -> list[dict]:
    """Записи, которые нужно удалить."""
    nets = {lid: Nets(c) for lid, c in (job.get("lists") or {}).items()}
    skip = Nets(job.get("skip") or [])
    clients = job.get("clients") or {}
    quic = set(job.get("quic") or ())
    who, marks = set(job.get("who") or ()), set(job.get("marks") or ())
    out = []
    for e in entries:
        src = who_of(e)
        c = clients.get(src)
        if src in who and e.get("mark", 0) & ~QUIC_CT_BIT in marks:
            out.append(e)
            continue
        if c is None and src not in quic:
            continue
        ip = int(ipaddress.IPv4Address(e["dst"]))
        if ip in skip:
            continue                    # сам сервер и местные сети: правила их не касаются
        if src in quic and e["proto"] == socket.IPPROTO_UDP and e["dport"] == 443 and e["mark"] & QUIC_CT_BIT:
            out.append(e)
            continue
        if c is None:
            continue
        was = path_of(c["old"], nets, ip)
        if was != path_of(c["new"], nets, ip):
            out.append(e)
        elif e["proto"] == socket.IPPROTO_TCP and e.get("dport") in WEB and e.get("rsrc") == e["dst"] and \
                any(x != was for x in c["new"].get("names") or ()):
            out.append(e)               # первое правило по сайту: чей это сайт, по записи не видно, а посредник о нём не знает
    return out


def strayed(job: dict, entries: list[dict]) -> list[dict]:
    """Записи соединений, чья дорога сменилась сама — выход упал, и клиентов ведёт его резерв, или он вернулся (этап 3.1, часть 5).
    Адрес отправителя ядро подменяет один раз на соединение: после смены дороги пакеты шли бы с адресом прежней — звонок, чужой VPN
    и загрузка молчали, пока приложение само не начнёт заново. Судим по самой записи, а не по «было и стало»: верно и после
    перезапуска панели, и ничьё соединение на своей дороге не трогается. Дорога в путях (pols) вместо выхода:
      "-" — закрыто сейчас («Блокировать», выход подключается): соединение ждёт, вернётся выход — продолжится;
      "direct", "direct@адрес" — мимо выходов: не должно быть ни адреса туннеля, ни метки выхода;
      "=адрес" — через выход с этим адресом туннеля; "=" — через выход SOCKS5: адрес клиента не подменён;
      "bal=адрес" — балансировка: соединение держится на выходе из своей метки (live — работающие и подключающиеся), а без метки
        или с меткой лежащего уйдёт на назначенный."""
    w = job["ways"]
    nets = {lid: Nets(c) for lid, c in (job.get("lists") or {}).items()}
    skip, tunnels = Nets(job.get("skip") or []), set(w["tunnels"])
    live = {int(m): a for m, a in w["live"].items()}
    exits = {int(m) for m in w["marks"]}
    out = []
    for e in entries:
        ip = int(ipaddress.IPv4Address(e["dst"]))
        if ip in skip or e["rsrc"] != e["dst"]:
            continue                    # сам сервер и местные сети; посредник, DNS на сервере, порт, опубликованный Docker
        mark = e["mark"] & ~QUIC_CT_BIT
        if e["mark"] & QUIC_CT_BIT and mark in exits:
            way = VIA + live[mark] if mark in live else None        # решение по имени сайта держит выход у самого соединения
        else:
            way = path_of(w["pols"][w["who"][who_of(e)]], nets, ip)
            if way.startswith(BALANCED):
                way = VIA + live.get(mark, way[len(BALANCED):])
        if way == KEEP:
            continue
        if way is not None and way.startswith(DIRECT):
            if mark in exits or (e["rdst"] in tunnels and e["rdst"] != e["src"]):
                out.append(e)
        elif way is None or e["rdst"] != (way[len(VIA):] or e["src"]):
            out.append(e)
    return out


def unnatted(entries: list[dict]) -> list[dict]:
    """Записи без подмены адреса отправителя: ответ идёт на сам адрес клиента (маршрутизатор пересылал без своих правил)."""
    return [e for e in entries if e.get("rdst") == e["src"]]


def orphans(entries: list[dict], marks, skip) -> list[dict]:
    """Записи UDP без подмены адреса, за которыми больше никого нет (Щ1.05): не перенаправленные (посредник, DNS на сервере, порт
    Docker), не к местным сетям и без метки работающего выхода SOCKS5 — у тех трёх подмены нет законно, и без записи живое
    соединение молчало бы. Остальным, у кого её нет законно, удаление не вредит: следующий пакет заведёт такую же."""
    marks, skip = set(marks), Nets(skip)
    return [e for e in unnatted(entries) if e["proto"] == socket.IPPROTO_UDP and e["rsrc"] == e["dst"]
            and e["mark"] & ~QUIC_CT_BIT not in marks and int(ipaddress.IPv4Address(e["dst"])) not in skip]


def through(entries: list[dict], marks, nat=()) -> list[dict]:
    """Записи соединений, шедших через выходы с этими метками или с подменой адреса на адрес туннеля (nat): у выходов AmneziaWG и
    WireGuard метку записи ставят только балансировка и решение по имени, остальное видно по подмене (этап 3.1, часть 4)."""
    marks, nat = set(marks), set(nat)
    return [e for e in entries if e.get("mark", 0) & ~QUIC_CT_BIT in marks or (e.get("rdst") in nat and e["rdst"] != e["src"])]


def delete(sock: socket.socket, entries: list[dict]) -> int:
    """Удаление записей по их кортежу (и номеру записи). Без подтверждений: ошибка придёт сообщением, её читаем в конце
    (запись могла исчезнуть сама — это не ошибка)."""
    n = 0
    for seq, e in enumerate(entries, 2):
        if not e.get("tuple"):
            continue
        sock.send(_msg(IPCTNL_MSG_CT_DELETE, NLM_F_REQUEST, seq, e["tuple"] + e.get("extra", b"")))
        n += 1
    sock.setblocking(False)
    try:
        while sock.recv(1 << 16):
            pass
    except OSError:
        pass
    return n


def mine(s: socket.socket, job: dict, ips) -> list[dict]:
    """Записи этих клиентов — и соединений из сетей за ними ("behind"), с пометкой, чьи они."""
    own = Behind(job.get("behind"))
    out = dump(s, Of(ips, own) if own.spans else frozenset(ips))
    for e in out:
        e["who"] = own.client(e["src"])
    return out


def main() -> None:
    job = json.loads(sys.stdin.read() or "{}")
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER) as s:
        s.bind((0, 0))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
        if job.get("subnets"):
            todo = got = dump(s, SrcIn(job["subnets"]))         # все соединения клиентов этих сетей
            if job.get("nonat"):
                todo = unnatted(got)
            if job.get("dport"):
                todo = [e for e in todo if e["dport"] == job["dport"]]
            if job.get("marks"):
                todo = through(todo, job["marks"], job.get("nat") or ())
        elif "to" in job:
            at = {(a, int(p)) for a, p in job["to"]}
            got = dump(s, to=frozenset(a for a, _ in at))
            todo = [e for e in got if e["proto"] == socket.IPPROTO_UDP and (e["dst"], e["dport"]) in at]
        elif "from" in job:
            at = {(a, int(p)) for a, p in job["from"]}
            got = dump(s, frozenset(a for a, _ in at))
            todo = [e for e in got if e["proto"] == socket.IPPROTO_UDP and (e["src"], e["sport"]) in at]
        elif job.get("stray"):
            got = mine(s, job, job["stray"])
            todo = orphans(got, job.get("marks") or (), job.get("skip") or [])
        elif job.get("ways"):
            got = mine(s, job, job["ways"]["who"])
            todo = strayed(job, got)
        else:
            got = mine(s, job, {*(job.get("clients") or ()), *(job.get("quic") or ()), *(job.get("who") or ())})
            todo = changed(job, got)
        tell = set((job.get("ways") or job).get("tell") or ())
        gone = sorted({(e["src"], e["dst"]) for e in todo if e["src"] in tell and e["proto"] == socket.IPPROTO_TCP})
        print(json.dumps({"seen": len(got), "deleted": delete(s, todo), **({"gone": gone} if tell else {})}))


if __name__ == "__main__":
    main()

"""Запасной адрес сервера выхода (#70; этап 3.1, часть 5): у туннеля AmneziaWG или WireGuard один сервер и две дороги к нему — основная
(Endpoint конфига, часто — по внутренней сети) и запасная (поле «Запасной адрес сервера»). Основная замолчала — туннель за 2–5 с
переводится на запасную на ходу, соединения клиентов живут; ожила — обратно. Молчат обе — панель пробует их по очереди, а клиентами
распоряжается «Если сервер не отвечает», как у любого выхода."""
from __future__ import annotations

import contextlib
import os
import socket
import struct
import subprocess
import threading

from .. import config, nftgen, probe, srcaddr, system
from ..i18n import Msg
from .common import UpRT, clock, log
from .tunnels import tool_of

TICK = 0.5              # с: взгляд на счётчики туннелей (только когда есть выход с запасным адресом)
QUIET = 5               # с без единого байта от сервера: спросить самим (чаще — дорого: вопрос с ответом — ~300 байт, у тихого выхода ~5 МБ в сутки)
SILENT = 2              # с: пакеты уходят, ответа нет — дорога молчит
ASKS = 3                # …и столько своих вопросов подряд без ответа
# с: то же, пока на свои вопросы ни разу не ответили (DNS за выходом закрыт): WireGuard отвечает на данные сам, но не раньше 10 с
SLOW = 15
WG_ANSWER = 11          # с: …и столько его ждать после последнего взгляда на его счёт
TRY = 10                # с на новую дорогу: успевают два рукопожатия
BACK_TRY = 2            # с на пробу основной, когда запасная работает: клиенты эти секунды ждут
BACK = 180              # с: спрашивать (ping) основную, пока идём по запасной
BACK_MAX = 3600         # …не помогло или основная сразу замолкает — реже, до часа; не отвечает на ping — пробовать раз в час
HELD = 1800             # с: столько продержалась основная — прошлые неудачи не в счёт
HOLDS = 2               # с после перехода: держится ли адрес (WireGuard уходит на тот, откуда пришёл последний пакет сервера)
FLIPS = 3               # …вернул адрес столько раз подряд — новая дорога не годится
NAME_AGE = 60           # с: имя разбирается снова, когда дорогу меняют
LATE = 30               # с: обе дороги молчали дольше двух попыток (сервер перезагружался) — сначала проверить основную, потом говорить


class Road:
    """По какой дороге идёт туннель выхода и отвечает ли она. Одни решения — без сети и часов."""

    def __init__(self, now: float):
        self.spare = False                      # по запасной
        self.addr, self.text = "", ""           # «ip:порт», на который перевели ("" — с каким запущен), и что было в поле
        self.at = now                           # с какого времени
        self.trying = True                      # с этой дороги ещё ни байта
        self.trial = False                      # проба основной: не ответит — сразу обратно на запасную
        self.flips = 0                          # сколько раз WireGuard сам ушёл с нового адреса
        self.holds_at: float | None = None      # когда проверить, держится ли адрес
        self.rx = self.tx = -1
        self.heard = now                        # последний байт от сервера
        self.asked: float | None = now          # с какого времени пакеты уходят без ответа
        self.asks, self.said = 0, 0.0           # своих вопросов без ответа и когда был последний
        self.turn, self.good = 0, ""            # кого из серверов спрашивать следующим и кто ответил последним
        self.known = False                      # на свои вопросы за этим выходом отвечают
        self.peer_rx = 0                        # принято по счёту самого WireGuard (с ответами без данных) — пока known нет
        self.lost = now                         # когда выход остался без связи
        self.told = False                       # что последним сказано человеку: True — «на запасном»
        self.tell_at: float | None = None       # когда сказать
        self.trips = 0                          # сколько раз уходили с основной
        self.wait = BACK
        self.back_at = now                      # когда в последний раз спрашивали основную
        self.tried_at = now                     # когда в последний раз пробовали её сменой
        self.ping: tuple | None = None          # ответа основной ждём: (сокет, ip, когда)
        self.sock: socket.socket | None = None  # свои вопросы через выход

    def close(self) -> None:
        for s in (self.sock, self.ping and self.ping[0]):
            if s:
                s.close()
        self.sock = self.ping = None

    def look(self, now: float, rx: int, tx: int, answered: bool = False) -> None:
        """Счётчики туннеля сейчас; answered — пришёл ответ на свой вопрос."""
        self.known = self.known or answered
        if answered or 0 <= self.rx < rx:
            self.alive(now)
        elif self.asked is None and 0 <= self.tx < tx:
            self.asked = now
        self.rx, self.tx = rx, tx

    def alive(self, now: float) -> None:
        self.heard, self.asked, self.asks = now, None, 0

    def ask_due(self, now: float) -> bool:
        """Пора спросить самим: тихий выход — раз в QUIET, без ответа — каждый взгляд, а когда давно молчит — снова раз в QUIET. Пока не
        известно, отвечают ли за этим выходом, — раз в QUIET и под нагрузкой."""
        if self.asked is None:
            return now - max(self.heard if self.known else 0, self.said) >= QUIET
        return self.asks < 2 * TRY or now - self.said >= QUIET

    def silent(self, now: float) -> bool:
        """Дорога молчит: данные уходят, а от сервера ничего."""
        if self.asked is None or self.asks < ASKS:
            return False
        wait = (BACK_TRY if self.trial else TRY) if self.trying else SILENT if self.known else SLOW
        return now - self.asked >= wait

    def moved(self, now: float, spare: bool, addr: str, trial: bool = False) -> None:
        """Туннель переведён на дорогу spare по адресу addr."""
        if not self.trying:                     # ушли с работавшей
            if not trial:
                self.lost = now
            if spare and not self.spare:        # основная замолчала; сразу после возвращения — спрашивать её реже
                self.wait = min(self.wait * 2, BACK_MAX) if self.trips and now - self.at < HELD else BACK
                self.trips += 1
                self.back_at = self.tried_at = now
        elif self.trial and spare:              # проба основной не удалась
            self.wait, self.back_at, self.lost = min(self.wait * 2, BACK_MAX), now, now
        if trial:
            self.tried_at = now
        self.spare, self.addr, self.at, self.trial, self.trying = spare, addr, now, trial, True
        self.flips, self.holds_at, self.tell_at = 0, None, None
        self.asked, self.asks, self.said = now, 0, 0.0

    def settled(self, now: float) -> None:
        """С новой дороги пришёл ответ."""
        self.trying, self.trial, self.holds_at = False, False, now + HOLDS
        if self.told == self.spare:
            return
        late = self.spare and now - self.lost > 2 * TRY
        self.tell_at = now + (LATE if late else 0)
        if late:
            self.back_at = now - self.wait + LATE / 3

    def tell(self, now: float) -> bool:
        """Пора сказать человеку о смене дороги."""
        if self.tell_at is None or now < self.tell_at or self.trying:
            return False
        self.told, self.tell_at = self.spare, None
        return True


def net_dev(pid: int) -> dict[str, tuple[int, int]]:
    """Счётчики интерфейсов в сети процесса: {имя: (принято, отправлено)}, байты."""
    out = {}
    try:
        with open(f"/proc/{pid}/net/dev") as f:
            for ln in f:
                name, sep, rest = ln.partition(":")
                n = rest.split()
                if sep and len(n) >= 9:
                    out[name.strip()] = int(n[0]), int(n[8])
    except (OSError, ValueError):
        pass
    return out


def sock_in(pid: int, kind: int, proto: int, mark: int, family: int = socket.AF_INET) -> socket.socket | None:
    """Сокет в сети процесса pid, пакеты — с меткой mark. Сеть у сокета та, в которой он создан; setns меняет сеть своего потока,
    поэтому поток — отдельный."""
    got: list[socket.socket] = []

    def run():
        s = None
        try:
            fd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
            try:
                os.setns(fd, os.CLONE_NEWNET)
            finally:
                os.close(fd)
            s = socket.socket(family, kind, proto)
            s.setblocking(False)
            if mark:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
            got.append(s)
        except OSError as e:
            if s:
                s.close()
            log.info("a socket in the network of the exits: %s", e)
    th = threading.Thread(target=run, name="spare-socket", daemon=True)
    th.start()
    th.join(5)
    return got[0] if got else None


# вопрос DNS «корень, SOA»: ответ — сотня байт, есть у любого сервера и ни о чём не говорит
QUESTION = struct.pack("!HHHHHH", 0x5370, 0x0100, 1, 0, 0, 0) + b"\0" + struct.pack("!HH", 6, 1)


def echo(num: int) -> bytes:
    """Пакет ping с номером num."""
    words = (0x0800, 0x5370, num)
    total = sum(words)
    total = (total & 0xFFFF) + (total >> 16)
    return struct.pack("!HHHH", words[0], ~total & 0xFFFF, *words[1:])


def received(s: socket.socket) -> list[tuple[bytes, str]]:
    """Всё, что пришло на сокет: [(пакет, от кого)]."""
    out = []
    while len(out) < 64:
        try:
            data, who = s.recvfrom(2048)
        except OSError:                         # больше нет; сеть исчезла — тоже «нет»
            break
        out.append((data, who[0]))
    return out


class SpareMixin:
    """Присмотр за выходами с запасным адресом (часть Engine)."""

    def _watch_spare(self) -> None:
        while not self.stop_ev.is_set():
            busy = False
            try:
                busy = self._spare_tick(clock())
            except Exception:  # noqa: BLE001
                log.exception("spare addresses of exits")
            self.stop_ev.wait(TICK if busy else 2)

    def _spare_note(self, st: dict) -> None:
        """Конец прохода: за какими выходами смотреть — с настройками этого прохода (снимок из store каждые полсекунды — копия всего
        состояния, она дорога). Поле очистили, а туннель на запасном, — ещё один раз: вернуть на основной."""
        self._spares = st, {u["id"]: u for u in st["upstreams"] if (r := self.rt.get(u["id"])) and r.kind != "socks5"
                            and (u.get("spare") or self.on_spare(u))}

    def on_spare(self, u: dict) -> bool:
        """Туннель выхода сейчас на запасном адресе."""
        return getattr(getattr(self.rt.get(u["id"]), "road", None), "spare", False) is True

    def _spare_tick(self, now: float) -> bool:
        t, (st, ups) = self.target, getattr(self, "_spares", None) or ({}, {})
        if not ups or t is None or config.DRY_RUN:
            return False
        counts = net_dev(t.pid)
        for uid, u in ups.items():
            r = self.rt.get(uid)
            if r is not None and r.target_key == t.key and r.iface in counts:
                try:
                    self._spare_look(t, st, u, r, now, counts[r.iface])
                except (system.SysError, subprocess.SubprocessError, OSError) as e:        # туннель перезапускают, завис amneziawg-go
                    log.info("%s: the spare address: %s", r.iface, e)
        return True

    def _spare_look(self, t: system.Target, st: dict, u: dict, r: UpRT, now: float, count: tuple[int, int]) -> None:
        """Один выход: отвечает ли его дорога, не пора ли на другую."""
        road = r.road
        if road is None:
            road = r.road = Road(now)
            self.road_addr(u, True)             # имя запасного — разобрать заранее
        got = received(road.sock) if road.sock else []
        road.good = got[-1][1] if got else road.good
        road.look(now, *count, answered=bool(got))
        there = not road.spare
        if road.spare and not u.get("spare"):
            self._spare_move(t, st, u, r, now, False)
        elif road.spare and road.text != u["spare"]:
            self._spare_move(t, st, u, r, now, True)
        elif not self.road_ok(st, u, road.spare) and self.road_ok(st, u, there):      # исходящий адрес этой дороги перестал работать
            self._spare_move(t, st, u, r, now, there)
        elif road.trying and road.heard > road.at:
            if self._spare_holds(t, u, r, now):
                road.settled(now)
            elif road.flips >= FLIPS and road.trial:        # сервер отвечает всё время по запасной: основная его не слышит
                self._spare_move(t, st, u, r, now, True)
        elif road.silent(now) and not self._spare_peer(t, r, now):
            if not self._spare_move(t, st, u, r, now, there):
                self._spare_move(t, st, u, r, now, road.spare)      # второй дороги нет: имя первой могло сменить адрес
        elif road.holds_at is not None and now >= road.holds_at:
            road.holds_at = None if self._spare_holds(t, u, r, now) or road.flips >= FLIPS else now + HOLDS
        elif road.spare and not road.trying:
            self._spare_back(t, st, u, r, now)
        if road.tell(now):
            self.event("info", Msg("ev.exit_spare" if road.spare else "ev.exit_main", name=u["name"]))
        if road.ask_due(now):
            self._spare_ask(t, r, now)

    def _spare_move(self, t: system.Target, st: dict, u: dict, r: UpRT, now: float, spare: bool, trial: bool = False) -> bool:
        """Перевести туннель на дорогу spare. False — её нет: поле пусто, имя ещё не разобрано, исходящий адрес не работает, до IPv6 нет пути,
        туннель не ответил. Прежняя дорога (spare та же) и тогда получает новый срок: иначе всё это повторялось бы каждый взгляд."""
        addr, pc = self.road_addr(u, spare), self.parsed(u)
        say = log.debug if r.road.trying and not r.road.trial else log.info     # молчат обе — не строка каждые TRY секунд
        try:
            if not addr or not self.road_ok(st, u, spare):
                raise system.SysError(Msg("cfg.endpoint_resolve", host=self.road_host(u, spare)[0] or "—"))
            self._v6_route(t, addr.rpartition(":")[0].strip("[]"))
            self._move_road(t, r, pc, addr, self.road_mark(st, u, spare))
        except (system.SysError, subprocess.SubprocessError) as e:
            say("%s: no way to the %s address: %s", r.iface, "spare" if spare else "main", e)
            if spare == r.road.spare:
                r.road.moved(now, spare, r.road.addr)
            return False
        if not spare:
            r.conf_hash = self.up_hash(pc, r.mark)      # имя основной могло сменить адрес, а с ним и метку: туннель тот же
        r.road.moved(now, spare, addr, trial)
        r.road.text = u.get("spare") or ""
        say("%s: to the %s address%s", r.iface, "spare" if spare else "main", " (a trial)" if trial else "")
        return True

    def _spare_show(self, t: system.Target, r: UpRT) -> tuple[str, int]:
        """(адрес сервера у туннеля сейчас, принято от него байт — со служебными ответами WireGuard)."""
        p = t.ns([tool_of(r), "show", r.iface, "dump"], check=False, timeout=5)
        peer = next(iter(system._parse_dump(p.stdout or "").values()), None)
        return (peer["endpoint"] or "", peer["rx"]) if peer else ("", 0)

    def _spare_peer(self, t: system.Target, r: UpRT, now: float) -> bool:
        """На свои вопросы за этим выходом не отвечали ни разу (DNS там закрыт): может быть, отвечает сам WireGuard. У туннеля в ядре его
        ответы без данных уже в счётчике интерфейса, у amneziawg-go — только в его собственном счёте."""
        road = r.road
        if road.known or r.engine != "go" or (rx := self._spare_show(t, r)[1]) <= road.peer_rx:
            return False
        road.peer_rx = rx
        if road.trying:
            road.alive(now)
        else:
            road.asked = now - SLOW + WG_ANSWER
        return True

    def _spare_holds(self, t: system.Target, u: dict, r: UpRT, now: float) -> bool:
        """Туннель и правда на новом адресе? WireGuard сам уходит туда, откуда пришёл последний пакет сервера, — а он мог идти ещё по
        прежней дороге: поставить адрес снова."""
        road = r.road
        if not road.addr or self._spare_show(t, r)[0] == road.addr:
            return True
        flips, trying = road.flips + 1, road.trying
        self._move_road(t, r, self.parsed(u), road.addr, r.mark)
        if trying:
            road.moved(now, road.spare, road.addr, road.trial)
        road.flips = flips
        return False

    def _spare_back(self, t: system.Target, st: dict, u: dict, r: UpRT, now: float) -> None:
        """Идём по запасной: не ожила ли основная. Сначала ping мимо туннеля; ответила — пробная смена: замолчит на BACK_TRY — обратно. Не
        отвечает (ping бывает закрыт) — пробовать сменой раз в BACK_MAX."""
        road = r.road
        if road.ping:
            s, ip, at = road.ping
            ok = any(who == ip and data[-8:-6] == b"\0\0" and data[-4:-2] == b"\x53\x70" for data, who in received(s))     # ответ на echo()
            if not ok and now - at < BACK_TRY:
                return
            s.close()
            road.ping = None
            if ok or now - road.tried_at >= BACK_MAX:
                self._spare_move(t, st, u, r, now, False, trial=True)
        elif now - road.back_at >= road.wait:
            road.back_at = now
            addr = self.road_addr(u, False)
            ip = addr and srcaddr.ipv4(addr.rpartition(":")[0])
            s = sock_in(t.pid, socket.SOCK_RAW, socket.IPPROTO_ICMP, self.road_mark(st, u, False)) if ip else None
            if s is None:                       # IPv6 или сокета нет — только смена вслепую
                if addr and now - road.tried_at >= BACK_MAX:
                    self._spare_move(t, st, u, r, now, False, trial=True)
                return
            for n in (1, 2, 3):
                with contextlib.suppress(OSError):
                    s.sendto(echo(n), (ip, 0))
            road.ping = s, ip, now

    def _spare_ask(self, t: system.Target, r: UpRT, now: float) -> None:
        """Свой вопрос через выход: тому серверу DNS, который отвечал, и через раз — остальным по очереди (потерялся один пакет — не обрыв)."""
        road = r.road
        if road.sock is None:
            road.sock = sock_in(t.pid, socket.SOCK_DGRAM, 0, nftgen.mark_for(r.num))
        to, others = road.good, [x for x in probe.BEYOND if x != road.good]
        if not to or road.asks % 2:
            to, road.turn = others[road.turn % len(others)], road.turn + 1
        road.asks, road.said = road.asks + 1, now
        road.asked = now if road.asked is None else road.asked
        with contextlib.suppress(OSError):
            if road.sock:
                road.sock.sendto(QUESTION, (to, 53))

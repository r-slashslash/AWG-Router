"""Общий потолок памяти TCP у программы, которая ведёт соединения с двух сторон (1.27.0, этап 3.1, часть 3а; решение 10 —
журнал владельца 2026-12-19). Только стандартная библиотека, из панели не импортирует ничего.

Запас памяти под данные TCP у ядра один на весь сервер (`tcp_mem`; на 1 ГБ — 38–77 МБ). Программа, которая принимает
соединение клиента и открывает своё, держит в ядре две очереди на каждое: принятое, но ещё не прочитанное, и отправленное, но
ещё не подтверждённое, — до десяти мегабайт у одной быстрой загрузки. Запас кончился — ядро сжимает окна и бросает пакеты у
**всех** соединений сервера, а не только у этой программы (замер части 1).

Правило. Пока программа вместе со всеми своими соединениями помещается в свою долю, ядро само подбирает каждому размер
очередей, как обычно: одна загрузка получает всё. Не помещается — считается уровень L: соединению, которому хватает меньше
L, не мешает ничто, остальным — не больше L, а вместе — ровно доля (так наливают воду в сосуды разной глубины). Постоянный
размер на соединение не годится: одной загрузке он мал (на тестовом VPS — вдвое медленнее), тысяче — велик. И всегда: принятое,
которое только лежит (клиент медленнее прокси), убирается — у медленного клиента быстрый прокси наполнял мегабайты.
**Тесно** (на каждое меньше ROOMY; решения Щ, часть 2 — Щ2.17). Окно, обещанное прокси, назад не забрать: приложение перестанет
читать — прокси дошлёт всё, что обещано. Поэтому в тесноте считается не занятое, а обещанное, и окну положено не больше, чем нужно
этому соединению: скорость, с которой у него читают, × дорога до прокси (need). Лишнее убирается, а окно, которое не мешает,
заперто: растёт только то, что мешает, и растит его ядро (запертому больший размер окна не прибавляет — оно стоит на месте) — а
отдаётся ему окно только в счёт свободного (_let): за треть секунды шестьдесят окон, отпущенных разом, набирали 80 МБ.
Окно нового
соединения стоит до первого просмотра, а открылась сотня разом — оно сразу меньше. Сторона, где ничего не идёт (у загрузки — от клиента), не считается: сотня
таких окон съедала весь запас, хотя не займёт ничего. Соединения, где не идёт ничего совсем (пауза, пропавший телефон), своё уже
заняли, — остальным делится то, что осталось, но не меньше RESERVE: одна загрузка рядом с толпой не должна стоять из-за неё.
Доля — половина нижней границы `tcp_mem`, но не больше того, что оставили другие программы сервера (`/proc/net/sockstat`
считает всех): до границы, за которой ядро начинает сжимать, не доходит никто.

Занятое соединением — SO_MEMINFO (байты вместе с накладными ядра: мелкие пакеты занимают втрое больше своих данных).
Смотреть — только те соединения, где что-то шло с прошлого раза, и те, где уже лежит много (пропавший телефон не читает, а
очередь к нему стоит). Предел ставится на очередь (SO_RCVBUF, SO_SNDBUF) и снимается, когда снова всем хватает."""
from __future__ import annotations

import collections
import socket
import struct
import time

SO_MEMINFO = 55
SO_BUF_LOCK = 72                  # ядро 5.14+: вернуть ядру подбор размера очереди
SO_FORCE = (33, 32)               # SO_RCVBUFFORCE, SO_SNDBUFFORCE — мимо net.core.*mem_max (нужен CAP_NET_ADMIN)
SO_PLAIN = (socket.SO_RCVBUF, socket.SO_SNDBUF)
PLAIN_MAX = 212_992               # больше без этого права ядро молча не даёт (net.core.wmem_max как у всех)
PAGE = 4096
SHARE = 0.5                       # доля нижней границы tcp_mem — нашим соединениям
SAFE = 0.8                        # а все программы вместе — не выше этой части границы
LEAST = 0.125                     # но нам — не меньше: чужая память не останавливает выход совсем
ROOMY = 1 << 20                   # на соединение приходится меньше — тесно
RESERVE = 0.15                    # тесно, и толпа, у которой ничего не идёт, заняла всё — остальным вместе столько нижней границы
WINDOWS, STALL = 2.5, 0.02        # окну нужно столько раз «скорость × дорога»: ядро растит его за каждый оборот вдвое, и половина
                                  # места — накладные; к дороге — сколько программа сама не смотрит в сокет на занятом сервере, с
RTT_AT = 68                       # tcp_info.tcpi_rtt, мкс
SMALL = 65536                     # соединение, где лежит меньше, без движения не смотрим
L_MIN = 16384                     # меньше не сжимаем: окно в несколько пакетов ещё работает
OPEN = 2                          # ядро, которому отдали окно, растит его за пару оборотов примерно до стольких «нужно»
KEEP = 131_072                    # принятого, которое другая сторона ещё не забрала, столько может лежать всегда
HOLD, LAG = 0.5, 0.3              # лишнее — то, что пролежало столько секунд и больше, чем она забирает за столько
GENTLE = 0.25                     # за раз уменьшать на столько от прочитанного
STEP = 8192                       # ради меньшего предел не двигать
EVERY, SOON = 0.1, 0.025          # как часто смотреть, пока что-то идёт; занято больше трети доли — чаще: за 0,1 с
                                  # быстрая сеть кладёт десятки мегабайт
DUTY = 20                         # и не чаще, чем раз в столько затрат процессора на сам просмотр (тысячи соединений)
PRESSED, EMPTY = 0.7, 0.3         # очередь занята на столько — соединению мало того, что есть; почти пуста — мешает окно
FRESH = 0.5                       # столько секунд соединение — новое: сколько их вместе, ещё не видно
MISSES, NAP, NAP_MAX = 3, 0.05, 0.5     # «готов», а места нет: столько раз подряд — дальше по часам (nap)
INF = float("inf")


def nap(misses: int) -> float | None:
    """Через сколько снова писать в сокет, который столько раз подряд «готов», а места нет; None — ждать готовности, как обычно.
    Так бывает, когда память TCP у ядра кончилась совсем, а размер очереди держим мы: сама она почти пуста — «готов», а записать
    нечем. Без паузы программа занимала бы ядро процессора целиком, пока память не освободится (Щ4.07)."""
    return None if misses < MISSES else min(NAP_MAX, NAP * 2 ** min(misses - MISSES, 8))


def low_bound(tcp_mem=None, meminfo: str = "/proc/meminfo") -> int:
    """Нижняя граница tcp_mem в байтах. В сети маршрутизатора файла /proc/sys/net/ipv4/tcp_mem нет (он один на машину и виден
    только в её основной сети) — числа передаёт панель; нет и их — как считает ядро при запуске: 3/64 памяти."""
    try:
        low = int(tcp_mem[0]) * PAGE
        if low > 0:
            return low
    except (TypeError, ValueError, IndexError):
        pass
    try:
        with open("/proc/sys/net/ipv4/tcp_mem") as f:
            return int(f.read().split()[0]) * PAGE
    except (OSError, ValueError, IndexError):
        pass
    try:
        with open(meminfo) as f:
            return int(f.readline().split()[1]) * 1024 * 3 // 64
    except (OSError, ValueError, IndexError):
        return 32 << 20


def in_use(path: str = "/proc/net/sockstat") -> int | None:
    """Сколько памяти TCP занято на всей машине (во всех её сетях), байт; None — не узнать."""
    try:
        with open(path) as f:
            for ln in f:
                if ln.startswith("TCP:"):
                    w = ln.split()
                    return int(w[w.index("mem") + 1]) * PAGE
    except (OSError, ValueError, IndexError):
        pass
    return None


def level(wants: list, room: float) -> float | None:
    """Уровень L, при котором сумма min(x, L) равна room. None — помещаются все, ограничивать некого."""
    left = float(room)
    wants = sorted(wants)
    for i, x in enumerate(wants):
        n = len(wants) - i
        if x * n > left:
            return left / n
        left -= x
    return None


class Ceiling:
    """Потолок одной программы. Соединение — любой объект с полями socks (его сокеты), took (сколько байт прочитано из каждого с
    прошлого просмотра), hot (False), closed и pace(номер сокета, байт/с — с какой скоростью из него читали); программа зовёт
    add(), когда у соединения с hot == False что-то прошло. recv=False — очередь приёма не трогать (программа без CAP_NET_ADMIN,
    вход SOCKS5: вернуть прежнее окно было бы нечем), только отправку."""

    def __init__(self, later, tcp_mem=None, usage=in_use, now=time.monotonic, cpu=time.thread_time, recv: bool = True):
        self.later, self.usage, self.now, self.cpu, self.recv = later, usage, now, cpu, recv
        self.low = low_bound(tcp_mem)
        self.hot: list = []
        self.big: set = set()
        self.idle: dict = {}          # сокет → [с какого времени смотрим, меньше всего в очереди приёма, размер без лишнего,
                                      # прочитано с тех пор, как его уменьшали, прочитано с начала просмотра, байт/с в прошлый
                                      # просмотр, дорога, с]
        self.alive: dict = {}         # соединение → когда в нём последний раз что-то прошло
        self.tight: dict = {}         # (сокет, 0 приём | 1 отправка) → размер, который у очереди был до нашего предела
        self.total = 0                # занято нашими соединениями в прошлый просмотр
        self.peak = 0
        self.L: float | None = None
        self.busy = 0                 # соединений, где что-то шло, в прошлый просмотр
        self.fresh: collections.deque = collections.deque()       # когда открылись новые
        self.each = INF               # тесно — сколько приходится на одно соединение, иначе INF
        self.grant = 0.0              # тесно — насколько сейчас может вырасти одна очередь приёма (0 — обещано больше, чем есть)
        self.armed, self.at = False, now()
        self.back: bool | None = None
        self.let: dict = {}           # сокет → (до какого размера его окно, отпущенное ядру, скоро вырастет, до каких пор ждать)
        self.left = 0.0               # тесно — сколько ещё можно обещать в этот просмотр отпущенным
        self.thin: set = set()        # сокеты, чьё окно отпущено в тесноте: раздвинуть, когда она кончится (_widen)

    def set_low(self, tcp_mem) -> None:
        self.low = low_bound(tcp_mem)

    def add(self, s) -> None:
        s.hot = True
        self.hot.append(s)
        if not self.armed:
            self.armed, self.at = True, self.now()
            self.later(SOON if self.fresh else EVERY, self.tick)

    def share(self) -> float:
        """Сколько приходится на одно соединение вместе с теми, что открылись только что."""
        return self.low * SHARE / max(1, self.busy + self._new())

    def _new(self) -> int:
        """Сколько соединений открылось за последние FRESH секунд."""
        while self.fresh and self.fresh[0] <= self.now() - FRESH:
            self.fresh.popleft()
        return len(self.fresh)

    def open(self, sk) -> None:
        """Соединение с прокси открылось. До первого просмотра его окно не растёт: сотня загрузок разом набирала всё, что есть, раньше,
        чем мы посмотрим, — ядро растит окно вдвое за каждый оборот, а первые из сотни не знали, что они не одни. Вместе с теми, что
        открылись только что, на сервере тесно — окно сразу меньше обычного."""
        if not self.recv:
            return
        self.fresh.append(self.now())
        each, was = self.share(), self._size(sk, 0)
        size = min(was, max(2 * L_MIN, each / 2)) if each < ROOMY else was
        if was and (size < was or self._back(sk)) and self._set(sk, 0, int(size)):
            self.tight[(sk, 0)] = was

    def forget(self, s) -> None:
        """Соединение закрывается: его сокетов больше нет."""
        self.big.discard(s)
        self.alive.pop(s, None)
        for sk in s.socks:
            self.leave(sk)

    def leave(self, sk) -> None:
        self.idle.pop(sk, None)
        self.let.pop(sk, None)
        self.thin.discard(sk)
        if self.tight:
            self.tight.pop((sk, 0), None)
            self.tight.pop((sk, 1), None)

    def spare(self, sk, used: int, buf: int, took: int, now: float) -> float:
        """Размер очереди приёма без лишнего. Лишнее — то, меньше чего в ней не бывало за последние HOLD секунд, и больше, чем
        другая сторона забирает за LAG: убрать его она не заметит, ей всегда есть что отдать (так узнаёт лишнюю очередь CoDel ядра)."""
        x = self.idle.setdefault(sk, [now, used, INF, 0, 0, 0.0, None])
        x[1] = min(x[1], used)
        x[3] += took
        x[4] += took
        dt = now - x[0]
        if dt >= HOLD:
            keep = max(KEEP, x[4] / dt * LAG)
            x[:3] = now, used, (max(2 * KEEP, buf - x[1] + keep) if x[1] > keep else INF)
            x[4], x[5], x[6] = 0, x[4] / dt, None
        return x[2]

    def need(self, sk, took: int, dt: float) -> float:
        """Размер очереди приёма, при котором окно соединению не мешает: сколько за один оборот до прокси у него забирают —
        сейчас или в прошлый просмотр, что больше."""
        x = self.idle[sk]
        rate = max(took / dt, x[5])
        if rate * WINDOWS < SMALL:            # и при дороге в секунду хватит: не спрашивать
            return SMALL
        if x[6] is None:                      # дорога меняется редко: раз в HOLD
            try:
                x[6] = struct.unpack_from("=I", sk.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, RTT_AT + 4), RTT_AT)[0] / 1e6
            except (OSError, struct.error):
                x[6] = 0.1
        return max(SMALL, WINDOWS * rate * (x[6] + STALL))

    def room(self) -> float:
        """Сколько можно занять нашим соединениям вместе, байт."""
        used = self.usage()
        others = max(0, used - self.total) if used is not None else 0
        return max(self.low * LEAST, min(self.low * SHARE, self.low * SAFE - others))

    def tick(self) -> None:
        # затраты — временем процессора, а не по часам: сервер занят целиком — просмотр то и дело прерывают, и по часам он вышел бы
        # вдесятеро дороже, а смотреть реже нельзя именно тогда
        t0, c0 = self.now(), self.cpu()
        dt, self.at, self.armed = max(t0 - self.at, SOON / 2), t0, False
        todo = self.big.union(self.hot)
        for s in self.hot:
            s.hot = False
        self.hot, big, rows, total = [], set(), [], 0
        for s in todo:
            if s.closed:
                continue
            mine, went = 0, any(s.took)
            if went:
                self.alive[s] = t0
            still = t0 - self.alive.setdefault(s, t0) >= HOLD         # приложение не читает, телефон пропал
            for i, sk in enumerate(s.socks):
                took, s.took[i] = s.took[i], 0
                s.pace(i, took / dt)
                try:
                    m = struct.unpack("=9i", sk.getsockopt(socket.SOL_SOCKET, SO_MEMINFO, 36))
                except (OSError, struct.error):
                    continue
                mine += m[0] + m[5] + max(0, m[4])        # принято, отправлено, взято впрок (бывает и меньше нуля)
                rows.append((sk, 0, m[0], m[1], self.spare(sk, m[0], m[1], took, t0) if self.recv else INF, took, still))
                rows.append((sk, 1, m[5], m[3], INF, 0, still))
            total += mine
            if mine >= SMALL:
                big.add(s)
        self.total, self.big = total, big
        self.peak = max(self.peak, total)
        room = self.room()
        self.busy = len(todo)
        each = room / max(1, self.busy, self._new())
        self.each = each if each < ROOMY else INF
        self._crowd(rows, room, dt) if self.each < ROOMY else self._few(rows, room)
        if todo:                      # стихло всё — ещё один просмотр, и до следующих байт их нет
            self.armed = True
            self.later(max(SOON if total > room / 3 or self.let else EVERY, (self.cpu() - c0) * DUTY), self.tick)

    def _sent(self, sk, used: int, buf: int) -> float:
        """Сколько нужно очереди отправки. Упёрлась в наш предел — на самом деле не видно: просит сколько дадут."""
        return INF if used >= buf * PRESSED and (sk, 1) in self.tight else used

    def _few(self, rows: list, room: float) -> None:
        """Соединений немного: делится занятое, окна подбирает ядро."""
        lv = level([self._sent(sk, used, buf) if way else used for sk, way, used, buf, *_ in rows], room)
        self.L = None if lv is None else max(lv, L_MIN)
        for sk, way, used, buf, spare, _, _ in rows:
            if way or self.recv:
                self._fit(sk, way, used, buf, min(self.L or INF, spare), spare)
            if not way and self.L is None and sk in self.thin:
                self._widen(sk, buf)

    def _crowd(self, rows: list, room: float, dt: float) -> None:
        """Тесно: очереди отправки делят занятое, как всегда, а очередям приёма считается обещанное — придёт всё, и вместе с
        отправкой будет не больше room, — и каждому окну не больше, чем ему нужно (need)."""
        sunk = sum(used for _, _, used, _, _, _, still in rows if still)
        rows = [r for r in rows if not r[6]]
        room = max(room - sunk, self.low * RESERVE)
        lv = level([self._sent(sk, used, buf) if way else used for sk, way, used, buf, *_ in rows], room)
        self.L = None if lv is None else max(lv, L_MIN)
        needs = {sk: self.need(sk, took, dt) for sk, way, _, _, _, took, _ in rows if not way} if self.recv else {}
        # только те, куда что-то идёт или шло недавно (idle: прочитано с начала просмотра, байт/с в прошлый)
        flows = [(sk, used, buf) for sk, way, used, buf, *_ in rows if sk in needs and not way and (used or any(self.idle[sk][4:6]))]
        free = max(room - sum(used for _, way, used, *_ in rows if way), self.low * RESERVE / 2)
        t0 = self.now()
        self.let = {sk: x for sk, x in self.let.items() if x[1] > t0}
        given = sum(max(used, buf, self.let.get(sk, (0,))[0]) for sk, used, buf in flows)
        over = given > free
        self.left = (free - given) / 2
        lv = level([min(needs[sk], buf) for sk, _, buf in flows], free) if over else None
        self.grant = 0.0 if over else (free - given) / 2 / max(1, sum((sk, 0) in self.tight and buf < needs[sk] for sk, _, buf in flows))
        for sk, way, used, buf, spare, _, _ in rows:
            if way:
                self._fit(sk, 1, used, buf, self.L or INF, INF)
            elif sk in needs:
                if not over and (sk, 0) not in self.tight and needs[sk] <= buf <= spare and self._back(sk) and self._set(sk, 0, buf):
                    self.tight[(sk, 0)] = buf                   # не мешает — пусть и не растёт
                    self.let.pop(sk, None)
                self._fit(sk, 0, used, buf, max(L_MIN, min(needs[sk], lv or INF, spare)) if over else spare, spare,
                          needs[sk] if buf < needs[sk] and not over else 0)

    def _let(self, sk, buf: int, need: float) -> bool:
        """Тесно: можно ли отдать окно ядру. До следующего просмотра оно не спросит, поэтому то, до чего окно вырастет, занято уже
        сейчас; не помещается — ждёт следующего раза."""
        if need * OPEN - buf > self.left:
            return False
        self.left -= need * OPEN - buf
        self.let[sk] = need * OPEN, self.now() + HOLD
        return True

    def _fit(self, sk, way: int, used: int, buf: int, most: float, spare: float, grow: float | None = None) -> None:
        """Предел одной очереди: не больше most. grow — тесно: до какого размера ей надо вырасти (0 — незачем; None — не тесно, решает
        по тому, пуста ли она)."""
        was = self.tight.get((sk, way))
        if most < buf:
            if was is None and used <= most / 2 and spare == INF and grow is None:
                return
            if way == 0:
                # место в окне уже обещано другой стороне: пакеты, которым его не нашлось, ядро бросает, и скорость падает в
                # разы. Поэтому — понемногу, на долю прочитанного: столько освободится раньше, чем придёт обещанное
                most = max(most, buf - self.idle[sk][3] * GENTLE)
            if buf - most < min(STEP, buf / 8):
                return
            if way == 0:
                self.idle[sk][3] = 0
            if self._set(sk, way, int(most)):
                self.tight.setdefault((sk, way), buf)
        elif was is not None and (way or (used <= buf * EMPTY if grow is None else grow)):
            # места снова хватает (или другая сторона успевает забирать): вдвое за раз и не больше прежнего — иначе все разом
            # снова займут всё; дошли до прежнего — дальше снова решает ядро
            size = min(buf * 2, most, was)
            if grow:
                size = min(size, buf + self.grant)            # мельче 1/8 не растёт — выходит, не больше восьми таких долей
            if size >= was:
                if grow is None:
                    self._free(sk, way, was)
                    if not way:
                        self._widen(sk, was)
                elif self._let(sk, buf, grow):
                    self._free(sk, way, was)
                    self.thin.add(sk)
                elif was > buf:
                    self._set(sk, way, was)
            elif size - buf > buf / 8:
                self._set(sk, way, int(size))

    def _back(self, sk) -> bool:
        """Возьмёт ли ядро назад подбор размера (5.14+). Нет — запертое осталось бы таким навсегда: запирать только по нужде."""
        if self.back is None:
            try:
                sk.getsockopt(socket.SOL_SOCKET, SO_BUF_LOCK)
                self.back = True
            except OSError:
                self.back = False
        return self.back

    @staticmethod
    def _size(sk, way: int) -> int:
        """Размер очереди сейчас."""
        try:
            return struct.unpack("=9i", sk.getsockopt(socket.SOL_SOCKET, SO_MEMINFO, 36))[3 if way else 1]
        except (OSError, struct.error):
            return 0

    @staticmethod
    def _set(sk, way: int, size: int) -> bool:
        """Размер очереди. Ядро удваивает переданное число: в него входят и накладные. Без CAP_NET_ADMIN на машине (LXC) — только
        отправке и только малый: приёму вернуть прежнее окно потом было бы нечем."""
        for opt in (SO_FORCE[way], *([SO_PLAIN[1]] if way and size // 2 <= PLAIN_MAX else [])):
            try:
                sk.setsockopt(socket.SOL_SOCKET, opt, size // 2)
                return True
            except OSError:
                continue
        return False

    def _free(self, sk, way: int, size: int) -> None:
        """Прежний размер, и подбирает его снова ядро. До 5.14 вернуть это нельзя — остаётся прежний размер."""
        self._set(sk, way, size)
        self.tight.pop((sk, way), None)
        other = (sk, 1 - way) in self.tight
        try:
            # биты: 1 — отправку, 2 — приём держим мы; другая очередь этого сокета остаётся с нашим пределом
            sk.setsockopt(socket.SOL_SOCKET, SO_BUF_LOCK, (2 if way else 1) if other else 0)
        except OSError:
            pass

    def _widen(self, sk, size: int) -> None:
        """Раздвинуть отпущенное окно приёма (Э1.06). Само ядро растит его, только когда за оборот прочитано больше, чем бывало раньше, а
        запертое, выбранное целиком, больше не даст: на 5.15 и 6.1 загрузка оставалась на 64 КБ до конца. Порог чтения — на миг и назад:
        под него ядро раздвигает окно вдвое (tcp_set_rcvlowat) и дальше подбирает как обычно. Только когда места много: в тесноте окна,
        пошедшие в рост все разом, съедали память, стоило приложениям встать на паузу, — у остальных 46–140 Мбит/с вместо 400."""
        self.thin.discard(sk)
        if not self._back(sk):
            return                                      # до 5.14 размер и так держим мы
        try:
            for v in (size, 1):
                sk.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, v)
        except OSError:
            pass

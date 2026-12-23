"""Одна скорость клиента из нескольких устройств на разных протоколах (#88; 1.27.0, этап 3.2, часть 3б; решение владельца 2026-12-23).

Устройства одного протокола стоят в одной очереди tc (shaping: класс — один на клиента), и предел у них общий сам собой. У другого
протокола очередь другая — на своём интерфейсе (режим хоста) или в своей ветке (маршрутизатор), — и пока каждая держала бы предел
целиком, вместе они давали бы два. Поэтому предел делится между очередями: сколько идёт через все — не больше его самого.

Чья доля какая — раз в секунду, по тому, где сейчас идёт (Split.step): качает одно — ему весь предел, остальным остаётся low — чтобы
начать (на столько вместе бывает больше предела в первую секунду начавшего); качают несколько — поровну; кому столько не нужно — сколько
идёт, с запасом, остаток остальным. За один взгляд доля растёт и уменьшается не больше чем в GROW раз: начавшему — половина через две
секунды, а паузу в секунду загрузка почти не замечает. Поровну раз и навсегда нельзя: телефон, который качает один, получал бы половину.
Стихли все — снова поровну. У предела правила (share.py) порядок строже: там ядро не умеет менять скорость на ходу, и у нового «limit» в
запасе секунда.

Меняется доля командой `tc class change`: очередь остаётся на месте, ни один пакет не пропадает. Сколько прошло, спрашивается у ядра
(tcread). Не узнать — доли равные: предел держится и тогда."""
from __future__ import annotations

import functools
import logging
import socket
import threading
import time

from .. import shaping, tcread
from .share import AGAIN, FLOOR, GROW, HEAD, MISSES, REST, SHARE_EVERY, STEP, spare

log = logging.getLogger("awgr.engine")
LOW = 2.0                                   # Мбит/с: меньше не оставлять и молчащей, если предел невелик. Ядро ведёт счёт в секундах, а
                                            # пакеты бывают склеены по 64 КБ: на 0,2 Мбит/с один такой закрывает очередь на 2,6 с, и новая
                                            # скорость этого долга не убавляет — начавшее загрузку устройство стояло бы (сетевой тест)
FULL = 0.95                                 # занято столько своей доли — мало, и когда в очереди в этот миг никто не ждёт
MU = threading.RLock()                      # очереди ставит проход, доли меняет присмотр — кто-то один


def locked(fn):
    @functools.wraps(fn)
    def run(*a, **kw):
        with MU:
            return fn(*a, **kw)
    return run


def fill(pool: float, caps: dict[int, float]) -> dict[int, float]:
    """Поделить поровну; кому столько нельзя (caps) — остаток остальным."""
    out, left = {}, sorted(caps, key=lambda i: caps[i])
    for n, i in enumerate(left):
        out[i] = min(caps[i], pool / (len(left) - n))
        pool -= out[i]
    return out


class Split:
    """Доли одного предела (rate, Мбит/с) у очередей клиента в одну сторону."""

    def __init__(self, rate: float, queues: list[shaping.Queue], was: Split | None = None):
        self.rate, self.queues, n = rate, queues, len(queues)
        self.low = max(FLOOR, min(1 / n, LOW / rate))       # доля молчащей
        had = {(q.dev, q.parent): p for q, p in zip(was.queues, was.part)} if was else {}
        at = [(q.dev, q.parent) for q in queues]
        # знакомые очереди — со своими долями (предел могли сменить), новой — столько, чтобы начать: качающему половину не резать
        self.part = [had.get(a, self.low) for a in at] if had.keys() & set(at) else [1 / n] * n
        self.quiet = 0                          # взглядов подряд, когда не идёт ничего
        # (когда, [(прошло, ждёт, выброшено)]) прошлого взгляда: проход каждые 10 с смотреть заново не заставляет
        self.seen: tuple | None = was.seen if was and set(at) == set(had) else None
        self.blind = 0                          # взглядов подряд, когда ядро не ответило

    def ceil(self, i: int) -> float:
        """Предел очереди i сейчас, Мбит/с."""
        return min(self.rate * self.part[i], self.queues[i].ceil)

    def look(self, now: float, got: list[tuple[int, int, int] | None]) -> None:
        if None in got:
            self.blind += 1
            if self.blind >= MISSES:
                self.part = [1 / len(got)] * len(got)
            return
        last, self.seen, self.blind = self.seen, (now, got), 0
        if last is None or now - last[0] < SHARE_EVERY / 4 or any(b[0] < a[0] for a, b in zip(last[1], got)):
            return                              # сравнивать не с чем: первый взгляд или очередь сделана заново
        full = self.rate * 125_000 * (now - last[0])
        self.part = self.step([(b[0] - a[0]) / full for a, b in zip(last[1], got)],
                              [b[1] > 0 or b[2] > a[2] for a, b in zip(last[1], got)],
                              [q.ceil / self.rate for q in self.queues])

    def step(self, use: list[float], waits: list[bool], tops: list[float]) -> list[float]:
        """Новые доли. use — сколько прошло через каждую, в долях предела; waits — пакетам пришлось ждать или пропасть; tops — больше ей не
        даст общий предел её протокола."""
        p, n, low = self.part, len(self.part), self.low
        self.quiet = self.quiet + 1 if all(u < FLOOR / 4 for u in use) else 0
        # мало: пакеты ждут — и не по одной случайной капле (доля не занята и на четверть: держит что-то другое)
        few = [(w or u >= FULL * x) and u >= x / 4 for u, w, x in zip(use, waits, p)]
        if self.quiet or not any(few):
            return [1 / n] * n if self.quiet >= REST else p
        want = {i: min(max(p[i], low) * GROW, tops[i]) if few[i] else max(spare(use[i]), p[i] / GROW, low) for i in range(n)}
        # запас молчащих не вычитать — только то, что через них идёт: качающему одному — весь предел
        pool = 1 + sum(low - (0 if use[i] * HEAD <= FLOOR else min(low, spare(use[i]))) for i, v in want.items() if v <= low and not few[i])
        got = fill(pool, want)
        more = fill(max(0.0, pool - sum(got.values())), {i: max(0.0, tops[i] - got[i]) for i in range(n) if few[i]})
        new = [min(1.0, got[i] + more.get(i, 0.0)) for i in range(n)]
        # мелочь не менять — кроме той, без которой часть предела пропадает
        return new if max(abs(a - b) for a, b in zip(new, p)) >= STEP or sum(new) >= sum(p) + STEP / 2 else p


class SplitMixin:
    _splits: dict = {}                      # (номер клиента, сторона) → Split
    _split_now: dict = {}                   # (интерфейс, класс) → (очередь, предел в ядре) — где он не целиком
    _split_rd: tuple = (None, None, 0.0)    # (ключ цели, tcread.Reader | None, когда пробовать снова)
    _split_said = False

    def _split_take(self, want: dict) -> None:
        """Чьи пределы делятся с этого прохода (shaping.plan_groups: split)."""
        old, new = self._splits, {}
        for k, (rate, queues) in want.items():
            s = old.get(k)
            new[k] = s if s and (s.rate, s.queues) == (rate, queues) else Split(rate, queues, s)
        self._splits = new

    def _split_fresh(self, dev: str) -> None:
        """Очереди dev поставлены заново: пределы в них — целиком."""
        self._split_now = {k: v for k, v in self._split_now.items() if k[0] != dev}

    def _split_clear(self) -> None:
        """Очередей больше нет."""
        self._splits, self._split_now = {}, {}

    def _split_apply(self, t) -> None:
        """Пределы очередей — по долям; у кого делить больше не с кем — снова целиком. Сперва убавить, потом прибавить."""
        stand = getattr(self, "_shape", {})     # очереди, которые не встали, не трогать: их ставит следующий проход
        want = {(q.dev, q.minor): (q, s.ceil(i)) for s in self._splits.values() for i, q in enumerate(s.queues) if q.dev in stand}
        now, todo = {k: v for k, v in self._split_now.items() if k[0] in stand}, []
        for k, (q, c) in {**{k: (q, q.ceil) for k, (q, _) in now.items()}, **want}.items():
            have = now[k][1] if k in now else q.ceil
            if abs(c - have) > have / 1000:
                todo.append((c > have, k, q, c))
        self._split_now = {k: v for k, v in now.items() if k in want or v[1] != v[0].ceil}
        if not todo:
            return
        todo.sort(key=lambda x: x[0])
        err = self._tc_batch(t, "split", [shaping.change(q, c) for _, _, q, c in todo])
        if err:
            if not self._split_said:
                log.warning("speed limits: a client's share is not changed: %s", err)
            self._split_said = True
            return
        self._split_said = False
        self._split_now = {k: v for k, v in {**now, **{k: (q, c) for _, k, q, c in todo}}.items() if k in want}

    def _split_reader(self, t) -> tcread.Reader | None:
        key, rd, again = self._split_rd
        if key != t.key or rd is None and time.monotonic() >= again:
            if rd:
                rd.close()
            from .spare import sock_in
            sk = sock_in(t.pid, socket.SOCK_RAW, tcread.NETLINK_ROUTE, 0, socket.AF_NETLINK)
            rd = tcread.Reader(sk) if sk else None
            self._split_rd = (t.key, rd, time.monotonic() + AGAIN)
        return rd

    def _split_tick(self, t) -> None:
        """Раз в секунду (share._watch_share): сколько прошло через каждую очередь — и новые доли."""
        if t is None or not MU.acquire(blocking=False):
            return                              # проход сейчас ставит очереди — следующая секунда
        try:
            if not self._splits:
                return
            rd, now = self._split_reader(t), time.monotonic()
            for s in self._splits.values():
                s.look(now, [rd.stat(q.dev, shaping.CLASS + q.minor) if rd else None for q in s.queues])
            self._split_apply(t)
        finally:
            MU.release()

"""Балансировка: клиенты «как у всех» распределяются по рабочим выходам балансировки вместо выхода
по умолчанию. Только расчёт — без команд; результат движок кладёт в правила nftables (Sticky).

Скорости — сглаженные приращения учёта трафика (Traffic.take_recent): «сейчас» (NOW, для показа) и среднее примерно за
5 минут (AVG): по нему назначают и судят, тесно ли каналу, — короткая закачка никого не делает «тяжёлым». Загрузка
выхода — большая из двух сторон, загрузки и отдачи: доля от ширины канала (поля выхода); ограничение скорости — тоже
ширина: больше через выход не пройдёт. Не известна ни та, ни другое — как у самого широкого из известных, а не известны
ни у кого — NOMINAL у всех.

  * клиент без выхода (новый или его выход выпал: упал, выключен, исчерпал квоту, снят с балансировки) — сразу туда, где
    вместе с его трафиком загрузка будет меньше; при равной (ночью все около нуля) — где меньше активных клиентов, затем
    меньше клиентов вообще (с поправкой на ширину). Клиентов без выхода много — тяжёлые первыми. Балансировки (основная,
    протоколов, в правилах) видят решения друг друга сразу (Exits), а не когда трафик дойдёт до учёта;
  * пока часть выходов только подключается (запуск панели, перезагрузка сервера, вернулась связь), назначение временное:
    ответил ещё один — его прежние клиенты возвращаются, остальные временные раздаются заново. До 1.27.0 все оставались
    на ответившем первым. Выход, который лежал, пока другие работали, клиентов назад не забирает;
  * перенос — только когда каналу тесно: занят больше чем на BUSY дольше HOLD, и станет легче хотя бы на (1 − GAIN), а
    почти забитому (FULL) — любой, если другой выход намного свободнее (FREE). С одного выхода — не чаще одного за STEP,
    одного клиента — не чаще раза в CLIENT_PAUSE. Перенос не рвёт открытые соединения (ct mark, nftgen.Sticky): через
    новый выход идут только новые.

Клиент здесь — человек, а не устройство: у клиента из нескольких устройств (groups.py; 1.27.0, #88) имя — его номер «c_…», и выход у
всех устройств один — сайты видят его с одного адреса. Кто чей, знает движок (routes._balance).
"""
from __future__ import annotations

import math
import weakref

NOW = 30.0               # сглаживание скорости «сейчас», с
AVG = 300.0              # среднее для назначений и «тесно ли каналу», с
ACTIVE_BPS = 20_000      # клиент активен: больше 20 КБ/с хотя бы в одну сторону
BUSY = 0.5               # каналу тесно: занят больше чем наполовину…
HOLD = 180               # …столько секунд подряд
GAIN = 0.85              # перенос должен дать хотя бы 15 %: столько свободнее станет и прежний выход, и новый — прежнего
FULL = 0.8               # канал почти забит, а новый выход и с клиентом…
FREE = 0.35              # …почти втрое свободнее: переносить и того, кто один даст меньше 15 % (двадцать клиентов по 5 %)
STEP = 180               # с одного выхода — не чаще одного переноса за столько секунд
CLIENT_PAUSE = 600       # одного клиента — не чаще раза в 10 минут
SETTLE = 120             # рабочих выходов не было ни одного, и первый ответил: столько секунд ждём остальных
NOMINAL = 100.0          # Мбит/с: ширина канала, когда она не известна ни у одного участника
MAX_GAP = 120            # пауза между замерами больше — замер не считаем (панель стояла)
QUANT = 0.05             # загрузки, отличающиеся меньше чем на 5 %, считаются равными
QUIET = 100              # байт/с: меньше — затихло, забываем
NEVER = float("-inf")


def _bps(mbit: float) -> float:
    return mbit * 1_000_000 / 8


def _smooth(rates: dict, src: dict, dt: float, tau: float) -> None:
    """Приращения src за dt секунд → в сглаженные скорости rates (на месте: словарь бывает общим)."""
    a = 1 - math.exp(-dt / tau)
    for k in set(rates) | set(src):
        inst = src.get(k, (0, 0))
        old = rates.get(k, (0.0, 0.0))
        new = [old[i] + a * (inst[i] / dt - old[i]) for i in (0, 1)]
        if k not in src and max(new) < QUIET:
            rates.pop(k, None)
        else:
            rates[k] = new


class Exits:
    """Что знают о выходах все балансировки вместе — основная, протоколов и в правилах."""

    def __init__(self):
        self.now: dict[str, list[float]] = {}      # выход → [от клиентов, к клиентам] сейчас, байт/с
        self.avg: dict[str, list[float]] = {}      # то же, среднее за ~5 минут
        self.extra: dict[str, list[float]] = {}    # назначенное только что: трафик придёт, но в среднем его ещё нет
        self.left: dict[str, float] = {}           # выход → когда с него переносили последний раз
        # сколько клиентов на выходе у каждой балансировки; правило убрали — запись уходит вместе с ней
        self.seats: weakref.WeakKeyDictionary[Balancer, dict[str, int]] = weakref.WeakKeyDictionary()

    def add(self, uid: str, est, sign: int = 1) -> None:
        x = self.extra.setdefault(uid, [0.0, 0.0])
        x[0] = max(x[0] + sign * est[0], 0.0)
        x[1] = max(x[1] + sign * est[1], 0.0)

    def load(self, uid: str) -> tuple[float, float]:
        a, x = self.avg.get(uid, (0.0, 0.0)), self.extra.get(uid, (0.0, 0.0))
        return a[0] + x[0], a[1] + x[1]

    def fade(self, dt: float) -> None:
        """Среднее растёт к новому трафику ровно так, как убывает extra: сумма верна и сразу, и через пять минут."""
        k = math.exp(-dt / AVG)
        self.extra = {uid: [x[0] * k, x[1] * k] for uid, x in self.extra.items() if max(x) >= QUIET}


class Balancer:
    def __init__(self, exits: Exits | None = None):
        self.exits = exits or Exits()
        self.client_avg: dict[tuple[str, str], list[float]] = {}    # (клиент, выход) → среднее за ~5 минут, байт/с
        self.assign: dict[str, str] = {}       # клиент → id выхода
        self.wait: dict[str, str | None] = {}  # назначен на время: клиент → выход, которого ждёт (None — не было)
        self.moved: dict[str, float] = {}      # клиент → когда переносили
        self.last_move: dict | None = None     # {"pk", "from", "to"} — для журнала
        self._lent: dict[str, tuple[str, list[float]]] = {}     # временный: (выход, сколько ему приписали)
        self._seen: set[str] = set()           # рабочие выходы прошлого прохода
        self._dark = False                     # рабочих выходов не было ни одного
        self._settle = NEVER                   # до этого времени назначения временные (после _dark)
        self._last: float | None = None
        self._tight_since: float | None = None

    # ------------------------------------------------------------ скорости
    def _gap(self, now: float) -> float | None:
        last, self._last = self._last, now
        return now - last if last is not None and 0 < now - last <= MAX_GAP else None

    def feed(self, deltas: dict[tuple[str, str | None], list[int]], now: float) -> None:
        """Прирост байт по (выход, клиент) с прошлого вызова → скорости выходов (общие) и клиентов."""
        dt = self._gap(now)
        if dt is None:
            return
        per_exit: dict[str, list[int]] = {}
        for (out, _), d in deltas.items():
            e = per_exit.setdefault(out, [0, 0])
            e[0] += d[0]
            e[1] += d[1]
        _smooth(self.exits.now, per_exit, dt, NOW)
        _smooth(self.exits.avg, per_exit, dt, AVG)
        self.exits.fade(dt)
        _smooth(self.client_avg, {(pk, out): d for (out, pk), d in deltas.items() if pk}, dt, AVG)

    def feed_clients(self, deltas: dict[tuple[str, str], list[int]], now: float) -> None:
        """Только скорости клиентов (балансировка в правиле, 1.24.0): {(выход, клиент): прирост байт трафика правила}.
        Скорости выходов у такой балансировки — общие с основной (весь трафик выхода): exits ставит движок."""
        dt = self._gap(now)
        if dt is not None:
            _smooth(self.client_avg, {(pk, out): d for (out, pk), d in deltas.items() if out and pk}, dt, AVG)

    def rate(self, out: str) -> list[float]:
        """Скорость выхода сейчас — для показа."""
        return list(self.exits.now.get(out, (0.0, 0.0)))

    def rename(self, names: dict[str, str]) -> None:
        """Клиента теперь зовут иначе (names: прежнее имя → новое): ключ стал устройством клиента «c_…» или номер — снова ключом. Среднее
        его трафика и время последнего переноса — за ним; назначение переносит движок (_bal_seed)."""
        for pk, out in [k for k in self.client_avg if k[0] in names]:
            r, have = self.client_avg.pop((pk, out)), self.client_avg.get((names[pk], out), (0.0, 0.0))
            self.client_avg[(names[pk], out)] = [r[0] + have[0], r[1] + have[1]]
        for pk in [k for k in self.moved if k in names]:
            self.moved[names[pk]] = max(self.moved.pop(pk), self.moved.get(names[pk], NEVER))

    # ------------------------------------------------------------ загрузка
    @staticmethod
    def capacities(members: list[dict]) -> dict[str, tuple[float, float]]:
        """{id: (отдача, загрузка)} — сколько байт/с пропустит каждая сторона: меньшее из ширины канала и ограничения скорости.
        Вписана ширина одной стороны — и у другой такая же; не известно ничего — как у самого широкого из известных."""
        sides = {}
        for m in members:
            w = [m.get("width_up"), m.get("width_down")]
            sides[m["id"]] = [min((x for x in (m.get(k), w[i] or w[1 - i]) if x), default=None) for i, k in enumerate(("up", "down"))]
        top = [max((s[i] for s in sides.values() if s[i]), default=NOMINAL) for i in (0, 1)]
        return {uid: (_bps(s[0] or top[0]), _bps(s[1] or top[1])) for uid, s in sides.items()}

    @staticmethod
    def _load(r, cap) -> float:
        return max(r[0] / cap[0], r[1] / cap[1])

    # ------------------------------------------------------------ назначение
    def _picker(self, members: list[dict]):
        """Функция «выход для клиента со средним трафиком est»; take — записать его туда."""
        caps = self.capacities(members)
        ids = list(caps)
        width = {i: c[1] for i, c in caps.items()}
        active, total = dict.fromkeys(ids, 0), dict.fromkeys(ids, 0)
        for pk, uid in self.assign.items():
            if uid in total:
                total[uid] += 1
                active[uid] += max(self.client_avg.get((pk, uid), (0,))) >= ACTIVE_BPS
        seats = {i: sum(n.get(i, 0) for b, n in list(self.exits.seats.items()) if b is not self) for i in ids}

        def pick(est=(0.0, 0.0), take=False) -> str:
            busy = max(est) >= ACTIVE_BPS

            def key(i):
                r = self.exits.load(i)
                return (round(self._load((r[0] + est[0], r[1] + est[1]), caps[i]) / QUANT), (active[i] + busy) / width[i],
                        (total[i] + 1) / width[i], seats[i] / width[i], ids.index(i))
            uid = min(ids, key=key)
            if take:
                total[uid] += 1
                active[uid] += busy
                self.exits.add(uid, est)
            return uid
        return pick

    def pick(self, members: list[dict]) -> str | None:
        """Выход для клиента, которого панель ещё не знает."""
        return self._picker(members)() if members else None

    def plan(self, members: list[dict], clients: list[str], now: float, pending=()) -> dict[str, str]:
        """members — [{"id", "up", "down", "width_up", "width_down"}] рабочих выходов балансировки (Мбит/с или None) в порядке списка;
        clients — клиенты «как у всех»; pending — её выходы, которые ещё подключаются. → {клиент: id выхода}."""
        ids, keep = {m["id"] for m in members}, set(clients)
        for d in (self.assign, self.wait, self.moved, self._lent):
            for pk in [pk for pk in d if pk not in keep]:
                del d[pk]
        if not ids:
            # рабочих нет: кто где был, помнить — вернётся связь, и все они вернутся на свои места. Никто нигде не был —
            # балансировка была выключена: ждать некого, назначения сразу настоящие
            self.wait = self.home()
            self._dark = bool(self.wait)
            self.assign, self._lent, self._seen, self._tight_since = {}, {}, set(), None
            self.exits.seats.pop(self, None)
            return {}
        if self._dark:
            self._dark, self._settle = False, now + SETTLE
        soft = bool(pending) or now < self._settle
        was: dict[str, str] = {}                # у кого выход выпал: клиент → его прежний выход
        for pk, uid in list(self.assign.items()):
            if uid not in ids:
                was[pk] = self.assign.pop(pk)
                if uid in pending:
                    self.wait.setdefault(pk, uid)
        grown, self._seen = bool(ids - self._seen), ids
        for pk, home in list(self.wait.items()):
            if home in ids or grown:
                # прежний выход ответил — клиент снова на нём; ответил другой — временных раздать заново
                self.assign.pop(pk, None)
                if pk in self._lent:
                    self.exits.add(*self._lent.pop(pk), sign=-1)
            if home in ids:
                self.assign[pk] = home
                del self.wait[pk]
        todo = [pk for pk in sorted(keep) if pk not in self.assign]
        if todo:
            est, pick = self._estimates(todo, was), self._picker(members)
            for pk in sorted(todo, key=lambda pk: -max(est[pk])):
                self.assign[pk] = uid = pick(est[pk], take=True)
                if soft:
                    self.wait.setdefault(pk, None)
                    self._lent[pk] = (uid, est[pk])
                elif pk in was:
                    self.moved[pk] = now
        if not soft:
            self.wait, self._lent = {}, {}
        self._relieve(members, now)
        self.exits.seats[self] = self.counts()
        return dict(self.assign)

    def home(self) -> dict[str, str]:
        """Кто на каком выходе — помнить через перезапуск панели: временный клиент — на том, которого он ждёт; временный, у
        которого своего ещё не было, — ни на каком: иначе перезапуск в эту секунду оставил бы всех на ответившем первым."""
        return {pk: uid for pk, uid in {**self.assign, **self.wait}.items() if uid}

    def _estimates(self, pks: list[str], was: dict[str, str]) -> dict[str, list[float]]:
        """Сколько каждый клиент добавит выходу: его средний трафик через прежний выход; выхода не было — самый большой из его
        трафика (пришёл в балансировку с другого пути), не было и трафика — как у среднего активного клиента."""
        own: dict[str, list[float]] = {}
        for (pk, _), r in self.client_avg.items():
            if pk not in own or max(r) > max(own[pk]):
                own[pk] = r
        active = [r for r in self.client_avg.values() if max(r) >= ACTIVE_BPS]
        typical = [sum(r[i] for r in active) / len(active) for i in (0, 1)] if active else [0.0, 0.0]
        out = {}
        for pk in pks:
            prev = was.get(pk) or self.wait.get(pk)
            out[pk] = list(self.client_avg.get((pk, prev), (0.0, 0.0)) if prev else own.get(pk) or typical)
        return out

    # ------------------------------------------------------------ перенос
    def _relieve(self, members: list[dict], now: float) -> None:
        """Каналу тесно — перенести с него одного клиента."""
        caps = self.capacities(members)
        loads = {i: self._load(self.exits.load(i), c) for i, c in caps.items()}
        hi = max(loads, key=loads.get)
        best = self._best(hi, loads[hi], caps, now) if loads[hi] > BUSY and len(caps) > 1 else None
        if best is None:
            self._tight_since = None
            return
        if self._tight_since is None:
            self._tight_since = now
        if now - self._tight_since < HOLD or now - self.exits.left.get(hi, NEVER) < STEP:
            return
        _, pk, lo, r = best
        self.assign[pk] = lo
        self.exits.add(lo, r)
        self.moved[pk] = self.exits.left[hi] = now
        self._tight_since = None
        self.last_move = {"pk": pk, "from": hi, "to": lo}

    def _best(self, hi: str, load: float, caps: dict, now: float) -> tuple | None:
        """(загрузка после, клиент, куда, его трафик) — перенос, после которого более загруженный из двух выходов загружен меньше
        всего; None — легче не станет: один тяжёлый клиент займёт другой выход так же."""
        best, h = None, self.exits.load(hi)
        for pk, uid in self.assign.items():
            r = self.client_avg.get((pk, hi))
            if uid != hi or not r or max(r) < ACTIVE_BPS or now - self.moved.get(pk, NEVER) < CLIENT_PAUSE:
                continue
            rest = self._load((max(h[0] - r[0], 0), max(h[1] - r[1], 0)), caps[hi])
            for lo in caps:
                if lo != hi:
                    low = self.exits.load(lo)
                    there = self._load((low[0] + r[0], low[1] + r[1]), caps[lo])
                    after = max(rest, there)
                    worth = after <= GAIN * load or load > FULL and there <= FREE * load
                    if worth and (best is None or after < best[0]):
                        best = (after, pk, lo, r)
        return best

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for uid in self.assign.values():
            out[uid] = out.get(uid, 0) + 1
        return out

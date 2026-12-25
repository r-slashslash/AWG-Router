"""Один предел скорости правила на два вида выходов (решения Щ, часть 2, Щ2.11; решение владельца 2026-12-22: «если скорость общая на все
протоколы … логично, что каждому протоколу свой процент от этого предела»).

Скорость правила держат двое: соединения через туннели и «Напрямую» — ядро (nftgen._limit_chains), через выходы SOCKS5 — программа
(socksout.Fair). Правило с балансировкой ведёт одних клиентов туда, других сюда, и пока каждый держал предел целиком, вместе они
получали два. Теперь предел у такого правила делится: сумма долей не больше его самого.

Чья доля какая — раз в секунду, по тому, кто сейчас качает (Part.step): качает один — ему весь предел, второму остаётся FLOOR — чтобы
начать; оба — по числу клиентов, у которых что-то идёт. Второй начал — доля растёт в GROW раз за взгляд: до половины — за две
секунды. Поровну раз и навсегда нельзя: качающий один получал бы половину. Стихли оба — пополам: кто бы ни начал, медленным не будет.

Порядок: доля одного растёт только после того, как уменьшилась у другого. Программе — сразу (её доля — просто число), ядру — новый
«limit» (менять скорость на ходу оно не умеет) одной транзакцией (nftgen.limit_swap); у нового в запасе секунда его скорости, поэтому
меняется он, только когда есть зачем, а программа своё прибавляет взглядом позже. Что видно ядру (прошло, выброшено, сколько клиентов),
читает программа — она в той же сети (nftread.py), панель спрашивает её одну."""
from __future__ import annotations

import logging
import math
import os
import threading
import time

from .. import config, nftgen, system
from .common import RUN_DIR

log = logging.getLogger("awgr.engine")
SHARE_EVERY = 1.0            # с: как часто смотреть
FLOOR = 0.04                 # доля того, кто не качает: сверх предела — вместе с целым у другого не больше 104 %
GROW = 4                     # во столько раз за взгляд растёт доля того, кто начал качать
BUSY = 0.85                  # занято столько своей доли — мало
HEAD, STEP = 1.3, 0.05       # не качает, а немного идёт — оставить во столько раз больше, шагами по стольку
CALM, LONG = 2, 6            # столько взглядов подряд должно хватать, прежде чем долю уменьшить: не идёт ничего — и идёт, но мало (одна
                             # загрузка через ядро свою долю заполняет волнами: потеря, половина скорости, снова рост)
REST = 30                    # столько взглядов молчат оба — снова пополам
MOST = 0.9                   # качают оба — одному не больше
MISSES = 5                   # столько раз подряд не узнать или не поставить — предел снова держит каждый свой, как было,
AGAIN = 600                  # и столько секунд не пробовать
WAYS = "ud"                  # стороны: от клиентов, к клиентам — как у программы и в именах rl_<номер>_<сторона>


def other(k: float) -> float:
    """Доля программы, когда у ядра — k."""
    return 1.0 if k <= FLOOR else max(FLOOR, 1.0 - k)


def spare(rate: float) -> float:
    """Доля для того, кто не качает: сколько у него идёт, с запасом."""
    return FLOOR if rate * HEAD <= FLOOR else min(MOST, math.ceil(round(rate * HEAD / STEP, 6)) * STEP)


class Part:
    """Доли одного предела в одну сторону: kern — ядра, остальное — программы (other)."""

    def __init__(self):
        self.kern = 0.5
        self.calm = [0, 0]                    # взглядов подряд хватало: [ядру, программе]
        self.rest = 0
        self.last: tuple | None = None        # (когда, прошло у ядра, выброшено, прошло у программы, ждали у неё)

    def seen(self, now: float, *n: int) -> tuple | None:
        """Что прибавилось с прошлого взгляда: (секунд, …). None — сравнивать не с чем: первый раз или счётчики начались заново."""
        last, self.last = self.last, (now, *n)
        if last is None or now - last[0] < SHARE_EVERY / 4 or any(b < a for a, b in zip(last[1:], n)):
            return None
        return (now - last[0], *(b - a for a, b in zip(last[1:], n)))

    def step(self, kern: float, lost: bool, kern_who: int, prog: float, wait: bool, prog_who: int, part: float) -> float:
        """Новая доля ядра. kern, prog — сколько прошло, в долях предела; lost, wait — не поместившееся было; who — клиентов; part —
        доля программы за это время (прибавляет она взглядом позже ядра)."""
        k, s = self.kern, other(self.kern)
        busy = (kern >= BUSY * k or lost and kern >= k / 4, prog >= BUSY * part or wait and prog >= part / 4)
        for i in (0, 1):
            self.calm[i] = 0 if busy[i] else self.calm[i] + 1
        calm = [n >= (CALM if rate < FLOOR else LONG) for n, rate in zip(self.calm, (kern, prog))]
        self.rest = self.rest + 1 if kern < FLOOR / 4 and prog < FLOOR / 4 else 0
        if self.rest:
            return 0.5 if self.rest >= REST else k
        if all(busy):
            fair = min(MOST, max(1 - MOST, kern_who / max(1, kern_who + prog_who)))
            if abs(fair - k) < STEP:
                return k
            return min(fair, max(k, FLOOR) * GROW) if fair > k else 1 - min(1 - fair, s * GROW)
        if busy[0] and calm[1]:
            left = spare(prog)
            return max(k, 1.0 if left <= FLOOR else 1 - left)
        if busy[1] and calm[0]:
            return min(k, spare(kern))
        return k


class ShareMixin:
    _share_mu = threading.Lock()                          # набор правил и доли в нём меняет кто-то один
    _shared: frozenset = frozenset()                      # номера ограничений, чей предел делится (_sox_conf)
    _share_full: dict = {}                                # (номер, сторона) → предел целиком, байт/с — у стоящего набора
    _parts: dict = {}                                     # (номер, сторона) → Part
    _share_bad = 0                                        # неудач подряд
    _share_off: tuple = ("", 0.0)                         # цель, где поделить не вышло, и до каких пор не пробовать

    def share_plan(self, st: dict) -> tuple[dict, dict]:
        """Чьи пределы делятся в наборе правил, который сейчас встанет: ({(номер, сторона): предел целиком}, {…: Part}). Доли тех, что
        были, остаются."""
        rates = self.limit_rates(st) if self._shared else {}
        full = {(j, w): r for j in self._shared for w, r in zip(WAYS, reversed(rates.get(j, (0, 0)))) if r}
        return full, {k: self._parts.get(k) or Part() for k in full}

    @staticmethod
    def share_rates(plan: tuple[dict, dict]) -> dict[tuple[int, str], float]:
        """Скорость пределов ядра с учётом долей."""
        return {k: r * plan[1][k].kern for k, r in plan[0].items()}

    def _put_rules(self, t: system.Target, st: dict, path: str, text: str) -> None:
        """Поставить набор правил — с нынешними долями. Не встал — ошибка nft, и всё, что о прежнем наборе, как было."""
        with self._share_mu:
            plan = self.share_plan(st)
            with open(path, "w") as f:
                f.write(nftgen.with_rates(text, self.share_rates(plan)))
                f.write(self.dns_open_text(text))
            t.ns(["nft", "-f", path], timeout=60)
            self.ruleset = text
            self.dns_open_done()
            self._share_full, self._parts = plan
            for p in self._parts.values():
                p.last = None                             # счётчики в новом наборе — с нуля

    def share_allowed(self, t: system.Target) -> bool:
        return self._share_off[0] != t.key or time.monotonic() >= self._share_off[1]

    def _watch_share(self) -> None:
        while not self.stop_ev.wait(SHARE_EVERY):
            if self._splits and not config.DRY_RUN:         # и предел клиента на разных протоколах (split.py)
                try:
                    self._split_tick(self.target)
                except Exception:  # noqa: BLE001 — следующая секунда попробует снова
                    log.exception("the shares of clients' speed limits")
            if not self._share_full or config.DRY_RUN:
                continue
            try:
                with self._share_mu:
                    self._share_tick(self.target)
            except Exception:  # noqa: BLE001 — следующая секунда попробует снова
                log.exception("the shares of rule limits")

    def _share_tick(self, t: system.Target | None) -> None:
        got = self.sox_ask({"op": "shares", "table": config.NFT_TABLE}, quiet=True) if self.sox else None
        now, lims = time.monotonic(), (got or {}).get("lims") or {}
        if t is None or not self._share_full:
            return
        new, mine, blind = {}, {}, False
        for (j, w), full in self._share_full.items():
            p, x, i = self._parts[(j, w)], lims.get(str(j)), WAYS.index(w)
            if x is None:                                 # программы нет: по её дороге не идёт ничего
                new[(j, w)] = 1.0
                p.last = None
                continue
            k = x.get("kern")
            if k is None or None in (k["got"][i], k["lost"][i]):
                blind = True
                continue
            d = p.seen(now, k["got"][i], k["lost"][i], x["got"][i], x["lack"][i])
            new[(j, w)] = p.kern if d is None else p.step(d[1] / d[0] / full, d[2] > 0, k["who"] or 0,
                                                          d[3] / d[0] / full, d[4] > 0, x["who"], x["part"][i])
            want = other(max(p.kern, new[(j, w)]))
            if abs(want - x["part"][i]) > 0.001:
                mine.setdefault(str(j), {})[w] = want
        if blind:
            return self._share_miss(t, "the kernel's counters are not read")
        # сперва убавить программе, потом прибавить ядру; ядру убавили — программа своё прибавит через взгляд
        if mine and not (self.sox_ask({"op": "share", "set": mine}, quiet=True) or {}).get("ok"):
            return self._share_miss(t, "SOCKS5 exits: a share is not taken")
        swap = {key: k for key, k in new.items() if abs(k - self._parts[key].kern) > 0.001}
        if swap:
            path = os.path.join(RUN_DIR, "share.nft")
            with open(path, "w") as f:
                f.write(nftgen.limit_swap(self.ruleset or "", {key: self._share_full[key] * k for key, k in swap.items()}))
            r = t.ns(["nft", "-f", path], check=False, timeout=30)
            if r.returncode:
                return self._share_miss(t, (r.stderr or r.stdout or "").strip()[-200:])
            for key, k in swap.items():
                self._parts[key].kern = k
        self._share_bad = 0

    def _share_miss(self, t: system.Target, why: str) -> None:
        self._share_bad += 1
        if self._share_bad >= MISSES:
            log.warning("rule limits: not shared between the kernel and SOCKS5 exits, each keeps its own: %s", why)
            self._share_off, self._share_bad = (t.key, time.monotonic() + AGAIN), 0
            self.wake.set()                                # следующий проход ставит оба предела целиком

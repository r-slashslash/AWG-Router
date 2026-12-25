"""Учёт трафика клиентов: итоги за всё время и по месяцам (data/traffic.json).

AWG отдаёт счётчики с момента подключения пира к интерфейсу, и они обнуляются при
перезапуске сервера или отключении клиента. Здесь мы копим прирост между опросами:
если счётчик стал меньше прежнего — значит, он обнулился, и весь текущий — новый трафик.
Первое наблюдение пира только запоминает точку отсчёта: трафик до появления панели
(или до обновления на версию с учётом) не считается — иначе в первый месяц попал бы
трафик за всё время работы сервера.
Направления — со стороны сервера: rx — получено от клиента (отдача клиента),
tx — отправлено клиенту (загрузка клиента).

Формат файла: {"_v": 2, "clients": {ключ: {"total", "months", "last", "by_out"}},
"outs": {выход: {"total", "months"}}, "acct": {"ip|интерфейс": [rx, tx]}}.
Файл версии 1.2.0 (без "_v") содержал этот лишний трафик — из него берём только
точки отсчёта.

Трафик по выходам (с 1.3.0) считает отдельная таблица nftables (nftgen.acct_ruleset):
счётчик на каждую пару «адрес клиента + интерфейс». Выход — "direct" или id выхода.
"outs" — итоги выходов по всем клиентам (не уменьшаются при удалении клиента: по ним
работают квоты выходов), "by_out" у клиента — {месяц: {выход: [rx, tx]}}, "acct" —
последние значения счётчиков, "server" — {"total", "months"}: итог всего сервера (с 1.13.0:
сумма прироста всех клиентов; не уменьшается при удалении клиента; при первом запуске
версии с ним — сумма итогов текущих клиентов), "sni" — {"pid", "vals"}: последние байты sniproxy.py по
«клиент|выход» (его соединения не транзитные, nftables их не считает). Номер формата прежний: новые ключи старые версии
просто не читают, и откат панели не обнуляет итоги клиентов.

Трафик по правилам (1.24.0): таблица nftables awgr_racct (nftgen.racct_ruleset) считает по «адрес клиента | номер
правила», sniproxy.py — по «клиент|выход|номер». Номер — место правила среди включённых правил клиента
(RULE_DEFAULT_SLOT — «По умолчанию»); какое это правило, говорит движок (rule_of). У клиента "by_rule" — {месяц:
{id правила | "_d": [rx, tx]}} за RULE_KEEP месяца ("_d" — его «По умолчанию»), "rules" — итоги правил по месяцам
({id | "_default": {"months"}}; "_default" — «По умолчанию» клиентов с общими правилами и общим выходом), "racct" —
последние значения счётчиков таблицы.

Пользователи SOCKS5 (1.27.0; решения Ч, Ч3б.07): счётчика VPN у прокси нет, и итоги клиента (всё время, месяц, сервер) —
из тех же таблиц, приростом: own — ключи таких клиентов. Не «отдать таблицу как счётчик VPN»
(update): у выключенного отсчёт становится нулём, а таблица не обнуляется — после «выключить и включить» прошлый месяц
засчитался бы заново, и лимит снова выключил бы человека.
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time

from . import config

log = logging.getLogger("awgr.traffic")

PATH = os.path.join(config.DATA_DIR, "traffic.json")
MONTH_RE = re.compile(r"^\d{4}-\d{2}\Z")
OUT_RE = re.compile(r"^(direct|[a-z0-9_]{1,24})\Z")
ACCT_KEY_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}\|[A-Za-z0-9_.@-]{1,15}\Z")
# «клиент|выход» и (1.24.0) «клиент|выход|номер правила»
SNI_KEY_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\|(direct|[a-z0-9_]{1,24})(?:\|(\d{1,2}))?\Z")
RACCT_KEY_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}\|\d{1,2}\Z")
RULE_RE = re.compile(r"^[a-z0-9_]{1,24}\Z")       # id правила (store.ID_RE), "_d", "_default"
RULE_KEEP = 2            # трафик клиента по правилам — за этот и прошлый месяц (иначе файл растёт на клиентах × правилах)
CLIENT_DEFAULT = "_d"    # «По умолчанию» самого клиента в by_rule
GENERAL_DEFAULT = "_default"    # «По умолчанию» общих правил в итогах правил — клиентов AmneziaWG; у остальных — general_default
FORMAT = 2
KEEP_MONTHS = 24
SAVE_EVERY = 60


def general_default(proto: str) -> str:
    """Ключ итога «По умолчанию» протокола (этап 3.1, Р16): у AmneziaWG — прежний, у остальных — «_default_wg». Панель до 1.27.0
    такие ключи читает и хранит (RULE_RE), но не показывает."""
    return GENERAL_DEFAULT if proto == "awg" else f"{GENERAL_DEFAULT}_{proto}"


def month_key(ts: float | None = None) -> str:
    return time.strftime("%Y-%m", time.gmtime(time.time() if ts is None else ts))


def _rec() -> dict:
    return {"total": [0, 0], "months": {}, "last": None}


def _pair(x) -> list[int] | None:
    ok = isinstance(x, list) and len(x) == 2 and all(
        isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in x)
    return list(x) if ok else None


def _add(d: dict, key: str, delta: list[int]) -> None:
    v = d.get(key) or [0, 0]
    d[key] = [v[0] + delta[0], v[1] + delta[1]]


def _trim(months: dict) -> None:
    if len(months) > KEEP_MONTHS:
        for old in sorted(months)[:-KEEP_MONTHS]:
            months.pop(old, None)


def _clean_months(v) -> dict:
    return {m: _pair(x) for m, x in (v.items() if isinstance(v, dict) else ())
            if isinstance(m, str) and MONTH_RE.match(m) and _pair(x)}


def _clean_by_rule(v) -> dict:
    out = {}
    for mk, m in (v.items() if isinstance(v, dict) else ()):
        if isinstance(mk, str) and MONTH_RE.match(mk) and isinstance(m, dict):
            r = {k: _pair(x) for k, x in m.items() if isinstance(k, str) and RULE_RE.match(k) and _pair(x)}
            if r:
                out[mk] = r
    for old in sorted(out)[:-RULE_KEEP]:
        out.pop(old)
    return out


def _clean_by_out(v) -> dict:
    out = {}
    for m, outs in (v.items() if isinstance(v, dict) else ()):
        if isinstance(m, str) and MONTH_RE.match(m) and isinstance(outs, dict):
            o = {k: _pair(x) for k, x in outs.items() if isinstance(k, str) and OUT_RE.match(k) and _pair(x)}
            if o:
                out[m] = o
    return out


class Traffic:
    def __init__(self, path: str = PATH):
        self.path = path
        self.lock = threading.RLock()      # чтение (view) тоже под ней: оно идёт из потоков HTTP
        self.data: dict[str, dict] = {}
        self.outs: dict[str, dict] = {}        # итоги выходов: {выход: {"total", "months"}}
        self.acct: dict[str, list[int]] = {}   # последние значения счётчиков nftables
        self.acct_synced = False               # acct соответствует таблице (есть в файле)
        self.sni: dict = {}                    # {"pid", "vals"} — последние байты sniproxy.py
        self.server: dict = {"total": [0, 0], "months": {}}   # итог всего сервера
        self.rules: dict[str, dict] = {}       # итоги правил: {id | "_default": {"months"}} (1.24.0)
        self.racct: dict[str, list[int]] = {}  # последние значения счётчиков awgr_racct: {"ip|номер": [rx, tx]}
        self.racct_synced = False
        self.rrecent: dict[tuple[str, str], list[int]] = {}   # прирост по (правило, клиент) — для балансировки в правиле
        self.reported: str | None = None       # за какой месяц уже были «Итоги месяца» в Telegram (1.24.0)
        # прирост по (выход, клиент) с прошлого take_recent(): по нему считается текущая скорость
        # выходов (балансировка, карточки выходов); в файл не пишется
        self.recent: dict[tuple[str, str | None], list[int]] = {}
        self._saved = 0.0
        self._dirty = False
        try:
            with open(path) as f:
                d = json.load(f)
        except (OSError, ValueError):
            d = None
        if isinstance(d, dict) and d.get("_v") == FORMAT and isinstance(d.get("clients"), dict):
            self.data = {k: v for k, v in d["clients"].items() if isinstance(v, dict)}
            self.outs, self.acct = self._clean_outs(d.get("outs")), self._clean_acct(d.get("acct"))
            self.acct_synced = isinstance(d.get("acct"), dict)
            self.sni = self._clean_sni(d.get("sni"))
            self.rules = self._clean_rules(d.get("rules"))
            self.racct = {k: _pair(x) for k, x in (d.get("racct") or {}).items()
                          if isinstance(k, str) and RACCT_KEY_RE.match(k) and _pair(x)} \
                if isinstance(d.get("racct"), dict) else {}
            self.racct_synced = isinstance(d.get("racct"), dict)
            self.reported = d["report"] if isinstance(d.get("report"), str) and MONTH_RE.match(d["report"]) else None
            if isinstance(d.get("server"), dict):
                self.server = self._clean_server(d["server"])
            else:
                self.server = self._seed_server(self.data)
                self._dirty = True
        elif isinstance(d, dict):
            # данные 1.2.0: итоги завышены, оставляем только точки отсчёта
            self.data = {k: {**_rec(), "last": v.get("last")} for k, v in d.items()
                         if isinstance(v, dict) and isinstance(v.get("last"), list)}
            self._dirty = True
            log.info("traffic: counters started over (data from 1.2.0 included pre-panel traffic)")

    # ---------------------------------------------------------------- учёт
    def update(self, clients: list[dict], now: float | None = None) -> None:
        now = time.time() if now is None else now
        mk = month_key(now)
        with self.lock:
            for c in clients:
                pk = c["public_key"]
                if not c.get("enabled"):
                    # отключённый пир убран из интерфейса: после включения счётчик начнётся с нуля
                    d = self.data.get(pk)
                    if d and d.get("last") != [0, 0]:
                        d["last"] = [0, 0]
                        self._dirty = True
                    continue
                live = c.get("live")
                if not live or "rx" not in live:        # у пользователя SOCKS5 счётчика нет: его трафик — из таблиц учёта (own=)
                    continue
                cur = [int(live.get("rx") or 0), int(live.get("tx") or 0)]
                d = self.data.setdefault(pk, _rec())
                last = d.get("last")
                if cur == last:
                    continue            # ничего не изменилось: файл не переписывать (раньше — каждую минуту)
                d["last"] = cur
                self._dirty = True
                if last is None:
                    continue            # первое наблюдение — только точка отсчёта
                delta = [cur[i] - last[i] if cur[i] >= last[i] else cur[i] for i in (0, 1)]
                if not any(delta):
                    continue
                self._add_total(d, delta, mk)
        if self._dirty and now - self._saved >= SAVE_EVERY:
            self.save()

    def _add_total(self, d: dict, delta: list[int], mk: str) -> None:
        """Прирост клиента — к его «всё время» и месяцу и к итогам сервера."""
        for x in (d, self.server):
            x["total"] = [x["total"][i] + delta[i] for i in (0, 1)]
            _add(x["months"], mk, delta)
            _trim(x["months"])

    @staticmethod
    def _without(delta: list[int], lost: dict | None, key: tuple) -> list[int]:
        """Прирост без выброшенного: lost — сколько байт от клиента ядро посчитало, а дальше они не пошли (UDP сверх предела у выходов
        SOCKS5, Щ2.12). Вычтенное из lost уходит; не поместилось — вычтется из следующего прироста."""
        n = min(delta[0], (lost or {}).get(key, 0))
        if n:
            lost[key] -= n
            if not lost[key]:
                del lost[key]
        return [delta[0] - n, delta[1]]

    def update_outs(self, counters: dict[tuple[str, str], list[int]], out_of, pk_of: dict[str, str],
                    fresh: bool = False, now: float | None = None, own=(), lost: dict | None = None) -> None:
        """Прирост счётчиков таблицы учёта → итоги выходов и разбивка клиентов.

        counters: {(ip, интерфейс): [от клиента, к клиенту]} — всё содержимое таблицы;
        out_of(интерфейс) → "direct" | id выхода | None (не считать); pk_of: ip → ключ клиента.
        Таблица наша, и каждый счётчик начинается с нуля, когда появляется пара
        «клиент + интерфейс», поэтому новая пара считается целиком. Исключение — панель
        впервые видит уже существующую таблицу без своих записей (например, удалили
        traffic.json): тогда, как и у клиентов, первое значение — только точка отсчёта.
        fresh — таблицу только что создали (в ней ничего не было); own — клиенты без счётчика VPN (SOCKS5): их итоги — отсюда.
        lost — {(ip, интерфейс): байт} — не считать (_without)."""
        now = time.time() if now is None else now
        mk = month_key(now)
        with self.lock:
            baseline = not self.acct_synced and not fresh
            seen = {}
            for (ip, ifn), cur in counters.items():
                key = f"{ip}|{ifn}"
                if not ACCT_KEY_RE.match(key):
                    continue
                cur = [int(cur[0]), int(cur[1])]
                seen[key] = cur
                last = self.acct.get(key)
                if last is None:
                    if baseline:
                        continue
                    last = [0, 0]
                delta = self._without([cur[i] - last[i] if cur[i] >= last[i] else cur[i] for i in (0, 1)], lost, (ip, ifn))
                out = out_of(ifn)
                if not any(delta) or out is None:
                    continue
                self._add_out(out, pk_of.get(ip), delta, mk, own)
            # пары, которых больше нет в таблице, забываем: если появятся снова — с нуля
            if seen != self.acct or not self.acct_synced:
                self.acct = seen
                self.acct_synced = True
                self._dirty = True
        if self._dirty and now - self._saved >= SAVE_EVERY:
            self.save()

    def take_recent(self) -> dict[tuple[str, str | None], list[int]]:
        """Прирост по (выход, клиент) с прошлого вызова — и обнуление."""
        with self.lock:
            r, self.recent = self.recent, {}
        return r

    def update_rules(self, counters: dict[tuple[str, int], list[int]], rule_of, pk_of: dict[str, str],
                     fresh: bool = False, now: float | None = None, own=(), lost: dict | None = None) -> None:
        """Прирост счётчиков awgr_racct ({(ip, номер правила): [от клиента, к клиенту]}) → трафик правил клиентов и
        итоги правил. rule_of(ip, номер) → (ключ у клиента, ключ итога или None) | None — не считать (правила с таким
        номером у клиента уже нет). Первое чтение таблицы, которой нет в файле, — только точки отсчёта, как у
        update_outs; fresh — таблицу только что поставили."""
        now = time.time() if now is None else now
        mk = month_key(now)
        with self.lock:
            baseline = not self.racct_synced and not fresh
            seen = {}
            for (ip, slot), cur in counters.items():
                key = f"{ip}|{slot}"
                if not RACCT_KEY_RE.match(key):
                    continue
                cur = [int(cur[0]), int(cur[1])]
                seen[key] = cur
                last = self.racct.get(key)
                if last is None:
                    if baseline:
                        continue
                    last = [0, 0]
                delta = self._without([cur[i] - last[i] if cur[i] >= last[i] else cur[i] for i in (0, 1)], lost, (ip, slot))
                keys = rule_of(ip, slot) if any(delta) else None
                if keys:
                    self._add_rule(pk_of.get(ip), keys, delta, mk, own)
            if seen != self.racct or not self.racct_synced:
                self.racct = seen
                self.racct_synced = True
                self._dirty = True
        if self._dirty and now - self._saved >= SAVE_EVERY:
            self.save()

    def _client(self, pk: str | None, own) -> dict | None:
        """Запись клиента. У клиента VPN её заводит update (первый взгляд на его счётчик); у клиента без него (own) — первый
        его трафик: без записи не считались ни итоги, ни «по выходам», ни личные правила с их лимитом."""
        if not pk:
            return None
        return self.data.setdefault(pk, _rec()) if pk in own else self.data.get(pk)

    def _add_rule(self, pk: str | None, keys: tuple, delta: list[int], mk: str, own=()) -> None:
        ck, tk = keys
        if tk:
            r = self.rules.setdefault(tk, {"months": {}})
            _add(r["months"], mk, delta)
            _trim(r["months"])
        d = self._client(pk, own)
        if d is not None and ck:
            br = d.setdefault("by_rule", {})
            _add(br.setdefault(mk, {}), ck, delta)
            for old in sorted(br)[:-RULE_KEEP]:
                br.pop(old, None)
            rr = self.rrecent.setdefault((ck, pk), [0, 0])
            rr[0] += delta[0]
            rr[1] += delta[1]
        self._dirty = True

    def take_recent_rules(self) -> dict[tuple[str, str], list[int]]:
        """Прирост по (правило, клиент) с прошлого вызова — и обнуление."""
        with self.lock:
            r, self.rrecent = self.rrecent, {}
        return r

    def _add_out(self, out: str, pk: str | None, delta: list[int], mk: str, own=()) -> None:
        rc = self.recent.setdefault((out, pk), [0, 0])
        rc[0] += delta[0]
        rc[1] += delta[1]
        o = self.outs.setdefault(out, {"total": [0, 0], "months": {}})
        o["total"] = [o["total"][i] + delta[i] for i in (0, 1)]
        _add(o["months"], mk, delta)
        _trim(o["months"])
        d = self._client(pk, own)
        if d is not None:
            bo = d.setdefault("by_out", {})
            _add(bo.setdefault(mk, {}), out, delta)
            _trim(bo)
            if pk in own:
                self._add_total(d, delta, mk)

    def update_sni(self, pid: int, vals: dict, valid: set[str], pk_of: dict[str, str],
                   now: float | None = None, rule_of=None, own=()) -> None:
        """Байты sniproxy.py с запуска процесса pid ({"ip|выход": [от клиента, к клиенту]}) →
        прирост к выходам и разбивке клиентов. Новый процесс считает с нуля, поэтому его
        значения — прирост целиком; повторное чтение того же файла ничего не добавляет.
        «ip|выход|номер» (1.24.0) — ещё и к правилу: rule_of(ip, номер) → (ключ у клиента, ключ итога) | None."""
        now = time.time() if now is None else now
        mk = month_key(now)
        with self.lock:
            last = (self.sni.get("vals") or {}) if self.sni.get("pid") == pid else {}
            seen = {}
            for key, cur in (vals.items() if isinstance(vals, dict) else ()):
                m = SNI_KEY_RE.match(key) if isinstance(key, str) else None
                cur = _pair(cur)
                if not m or cur is None:
                    continue
                seen[key] = cur
                prev = last.get(key) or [0, 0]
                delta = [cur[i] - prev[i] if cur[i] >= prev[i] else cur[i] for i in (0, 1)]
                if any(delta) and m.group(2) in valid:
                    self._add_out(m.group(2), pk_of.get(m.group(1)), delta, mk, own)
                if any(delta) and m.group(3) is not None and rule_of:
                    keys = rule_of(m.group(1), int(m.group(3)))
                    if keys:
                        self._add_rule(pk_of.get(m.group(1)), keys, delta, mk, own)
            if seen != last or self.sni.get("pid") != pid:
                self.sni = {"pid": pid, "vals": seen}
                self._dirty = True
        if self._dirty and now - self._saved >= SAVE_EVERY:
            self.save()

    @staticmethod
    def _clean_sni(v) -> dict:
        if not isinstance(v, dict) or not isinstance(v.get("pid"), int) or isinstance(v.get("pid"), bool):
            return {}
        vals = v.get("vals") if isinstance(v.get("vals"), dict) else {}
        return {"pid": v["pid"], "vals": {k: _pair(x) for k, x in vals.items()
                                          if isinstance(k, str) and SNI_KEY_RE.match(k) and _pair(x)}}

    def forget_out(self, out: str) -> None:
        """Выход удалён: его итоги и строки в разбивке клиентов больше не нужны."""
        with self.lock:
            hit = self.outs.pop(out, None) is not None
            for d in self.data.values():
                for m in (d.get("by_out") or {}).values():
                    hit = m.pop(out, None) is not None or hit
            if hit:
                self._dirty = True
        self.save()

    def save(self) -> None:
        with self.lock:
            if not self._dirty:
                return
            tmp = self.path + ".tmp"
            try:
                with open(tmp, "w") as f:
                    json.dump({"_v": FORMAT, "clients": self.data, "outs": self.outs, "acct": self.acct,
                               "sni": self.sni, "server": self.server, "rules": self.rules,
                               "racct": self.racct, "report": self.reported}, f)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, self.path)
                self._dirty = False
                self._saved = time.time()
            except OSError as e:
                log.warning("traffic save: %s", e)

    def forget(self, pk: str) -> None:
        with self.lock:
            if self.data.pop(pk, None) is not None:
                self._dirty = True
        self.save()

    # --- клиент из нескольких устройств (groups.py; 1.27.0, этап 3.2, часть 3а): то, чего у ключа больше нет, — под номером клиента
    def join(self, pk: str) -> dict:
        """Ключ становится устройством другого клиента: сколько он уже потратил — {"total", "month": месяц, "m": за месяц} (в счёт
        нового клиента не идёт). Разбивка по выходам и правилам — с начала: свои правила двух клиентов бывают с одними id."""
        mk = month_key()
        with self.lock:
            out = {"total": self.total(pk), "month": mk, "m": self.month(pk, mk)}
            d = self.data.get(pk)
            if d and (d.pop("by_out", None), d.pop("by_rule", None)) != (None, None):
                self._dirty = True
        self.save()
        return out

    @staticmethod
    def _after(d: dict, base: dict | None) -> tuple[list[int], dict]:
        """Итоги записи (всего, по месяцам) без того, что было до переноса (base из join)."""
        total, months = list(d.get("total") or [0, 0]), {m: list(v) for m, v in (d.get("months") or {}).items()}
        if base:
            less = lambda a, b: [max(0, a[i] - b[i]) for i in (0, 1)]  # noqa: E731
            total = less(total, base["total"])
            months = {m: less(v, base["m"]) if m == base["month"] else v for m, v in months.items() if m >= base["month"]}
        return total, months

    def leave(self, pk: str, cid: str, base: dict | None = None) -> None:
        """Устройство удалили или отделили: посчитанное с переноса остаётся у клиента cid, у ключа — ничего (точка отсчёта — прежняя:
        счётчики сервера идут как шли)."""
        with self.lock:
            d = self.data.get(pk)
            if d:
                self._into(cid, d, base)
                self.data[pk] = {**_rec(), "last": d.get("last")}
                self._dirty = True
        self.save()

    def settle(self, cid: str, pk: str, base: dict | None = None) -> None:
        """У клиента осталось одно устройство: его счёт — итоги этого устройства с переноса и всё, что лежало под номером клиента."""
        with self.lock:
            d, own = self.data.pop(cid, None), self.data.get(pk)
            if own and base:
                own["total"], own["months"] = self._after(own, base)
                self._dirty = True
            if d:
                self._into(pk, d, None)
                self._dirty = True
        self.save()

    def _into(self, key: str, d: dict, base: dict | None) -> None:
        dst = self.data.setdefault(key, _rec())
        total, months = self._after(d, base)
        _add(dst, "total", total)
        for m, v in months.items():
            _add(dst.setdefault("months", {}), m, v)
        _trim(dst["months"])
        for k, keep in (("by_out", KEEP_MONTHS), ("by_rule", RULE_KEEP)):
            for m, vals in (d.get(k) or {}).items():
                for x, v in vals.items():
                    _add(dst.setdefault(k, {}).setdefault(m, {}), x, v)
            for old in sorted(dst.get(k) or {})[:-keep]:
                dst[k].pop(old)

    def replace(self, data: dict, keep=()) -> None:
        """Восстановление из резервной копии. Итоги берём из копии, а точки отсчёта —
        текущие: счётчики интерфейса на этом сервере продолжают идти как шли. keep — клиенты, которых копия не знает: их итоги
        остаются (Ю1.10), иначе исчерпанный лимит начинался бы заново."""
        outs, server, rules = {}, None, {}
        if isinstance(data, dict) and data.get("_v") == FORMAT:
            outs = self._clean_outs(data.get("outs"))
            rules = self._clean_rules(data.get("rules"))
            if isinstance(data.get("server"), dict):
                server = self._clean_server(data["server"])
            data = data.get("clients") or {}
        elif isinstance(data, dict):
            data = {}                   # копия из 1.2.0: итоги в ней завышены

        with self.lock:
            cur = {k: v.get("last") for k, v in self.data.items()}
            out = {}
            for k, v in (data if isinstance(data, dict) else {}).items():
                if not isinstance(v, dict) or not _pair(v.get("total")):
                    continue
                rec = {"total": _pair(v["total"]), "months": _clean_months(v.get("months")),
                       "last": cur.get(k)}
                bo = _clean_by_out(v.get("by_out"))
                if bo:
                    rec["by_out"] = bo
                br = _clean_by_rule(v.get("by_rule"))
                if br:
                    rec["by_rule"] = br
                out[str(k)[:64]] = rec
            out.update({k: self.data[k] for k in keep if k in self.data and k not in out})
            self.data = out
            self.outs = outs
            self.rules = rules
            self.server = server or self._seed_server(out)
            self._dirty = True
        self.save()

    @staticmethod
    def _clean_outs(v) -> dict:
        out = {}
        for k, o in (v.items() if isinstance(v, dict) else ()):
            if isinstance(k, str) and OUT_RE.match(k) and isinstance(o, dict) and _pair(o.get("total")):
                out[k] = {"total": _pair(o["total"]), "months": _clean_months(o.get("months"))}
        return out

    @staticmethod
    def _clean_rules(v) -> dict:
        out = {}
        for k, o in (v.items() if isinstance(v, dict) else ()):
            if isinstance(k, str) and RULE_RE.match(k) and isinstance(o, dict):
                m = _clean_months(o.get("months"))
                if m:
                    out[k] = {"months": m}
        return out

    @staticmethod
    def _clean_server(v) -> dict:
        return {"total": _pair(v.get("total")) or [0, 0], "months": _clean_months(v.get("months"))}

    @staticmethod
    def _seed_server(clients: dict) -> dict:
        """Итог сервера, которого ещё не было в файле: сумма итогов клиентов (трафик уже удалённых
        клиентов взять неоткуда)."""
        srv = {"total": [0, 0], "months": {}}
        for d in clients.values():
            t = _pair(d.get("total"))
            if t:
                srv["total"] = [srv["total"][i] + t[i] for i in (0, 1)]
            for mk, v in _clean_months(d.get("months")).items():
                _add(srv["months"], mk, v)
        _trim(srv["months"])
        return srv

    @staticmethod
    def _clean_acct(v) -> dict:
        return {k: _pair(x) for k, x in (v.items() if isinstance(v, dict) else ())
                if isinstance(k, str) and ACCT_KEY_RE.match(k) and _pair(x)}

    # -------------------------------------------------------------- чтение
    # Чтение — под той же блокировкой, что и учёт: обход словаря месяцев, в который поток движка как раз
    # добавляет новый месяц, падал бы с RuntimeError (а с ним ответ /api/state).
    def month(self, pk: str, mk: str | None = None) -> list[int]:
        with self.lock:
            d = self.data.get(pk) or {}
            return list((d.get("months") or {}).get(mk or month_key(), [0, 0]))

    def total(self, pk: str) -> list[int]:
        with self.lock:
            return list((self.data.get(pk) or {}).get("total") or [0, 0])

    def used(self, pk: str, period: str) -> int:
        return sum(self.month(pk) if period == "month" else self.total(pk))

    def view(self, pk: str, history: bool = True) -> dict:
        """history=False — без помесячной истории за год: /api/state шлёт её каждые 5 секунд на каждого клиента,
        а интерфейс её не читает (на тысяче клиентов — половина ответа)."""
        with self.lock:
            m, t = self.month(pk), self.total(pk)
            d = self.data.get(pk) or {}
            hist = sorted((d.get("months") or {}).items())[-12:] if history else None
            by_out = dict((d.get("by_out") or {}).get(month_key()) or {})
        out = {"month_rx": m[0], "month_tx": m[1], "total_rx": t[0], "total_tx": t[1],
               "by_out": {k: list(v) for k, v in by_out.items()}}
        if history:
            out["history"] = [[k, v[0], v[1]] for k, v in hist]
        return out

    def out_month(self, out: str, mk: str | None = None) -> list[int]:
        with self.lock:
            o = self.outs.get(out) or {}
            return list((o.get("months") or {}).get(mk or month_key(), [0, 0]))

    def out_used(self, out: str) -> int:
        """Трафик выхода за текущий месяц (оба направления) — для квоты."""
        return sum(self.out_month(out))

    def out_view(self, out: str) -> dict:
        with self.lock:
            m = self.out_month(out)
            t = list((self.outs.get(out) or {}).get("total") or [0, 0])
            hist = sorted(((self.outs.get(out) or {}).get("months") or {}).items())[-12:]
        return {"month_rx": m[0], "month_tx": m[1], "total_rx": t[0], "total_tx": t[1],
                "history": [[k, v[0], v[1]] for k, v in hist]}

    def rules_month(self, mk: str | None = None) -> dict[str, list[int]]:
        """Итоги правил за месяц: {id | "_default": [rx, tx]}."""
        mk = mk or month_key()
        with self.lock:
            return {k: list(m) for k, o in self.rules.items() if (m := (o.get("months") or {}).get(mk))}

    def rule_used(self, rid: str) -> int:
        """Трафик правила за текущий месяц (оба направления) — для месячного лимита правила. Зовётся на каждое правило
        с лимитом у каждого клиента несколько раз за проход: только его месяц, без сборки итогов всех правил."""
        mk = month_key()
        with self.lock:
            m = ((self.rules.get(rid) or {}).get("months") or {}).get(mk)
            return sum(m) if m else 0

    def client_rules(self, pk: str, mk: str | None = None) -> dict[str, list[int]]:
        """Трафик клиента по правилам за месяц: {id правила | "_d": [rx, tx]}."""
        mk = mk or month_key()
        with self.lock:
            m = ((self.data.get(pk) or {}).get("by_rule") or {}).get(mk) or {}
            return {k: list(v) for k, v in m.items()}

    def rule_top(self, rid: str, n: int = 5, mk: str | None = None, of=None) -> list[tuple[str, list[int]]]:
        """Клиенты, больше всех потратившие по правилу за месяц: [(клиент, [rx, tx])], по убыванию. of(ключ) → чей он (у клиента из
        устройств — номер: они вместе, и то, что потратили удалённые) или None — не считать; без of — каждый ключ сам по себе."""
        mk, rows = mk or month_key(), {}
        with self.lock:
            for pk, d in self.data.items():
                v = ((d.get("by_rule") or {}).get(mk) or {}).get(rid)
                if v and sum(v) and (who := of(pk) if of else pk):
                    _add(rows, who, v)
        return sorted(rows.items(), key=lambda x: -sum(x[1]))[:n]

    def mark_reported(self, mk: str) -> None:
        with self.lock:
            self.reported = mk
            self._dirty = True
        self.save()

    def server_view(self) -> dict:
        """Трафик всего сервера: за текущий месяц и за всё время."""
        with self.lock:
            m = list((self.server.get("months") or {}).get(month_key()) or [0, 0])
            t = list(self.server.get("total") or [0, 0])
        return {"month_rx": m[0], "month_tx": m[1], "total_rx": t[0], "total_tx": t[1]}

    def export(self) -> dict:
        with self.lock:
            return json.loads(json.dumps({"_v": FORMAT, "clients": self.data, "outs": self.outs,
                                          "server": self.server, "rules": self.rules}))

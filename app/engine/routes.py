"""Куда идёт трафик: выход клиента и резервы (resolve), балансировка, политики для nftables (build_ruleset),
ip rule и маршруты таблиц выходов, sysctl."""
from __future__ import annotations

import copy
import ipaddress
import json
import os
import socket
import subprocess
import sys
import threading
import time

from .. import balance, behind, clbal, config, ctflush, groups, nftgen, protos, routernet, shaping, srcaddr, system
from ..i18n import Msg
from ..store import Store
from .common import HELD, RUN_DIR, clock, log

ROUTES_EVERY = 60                                # маршруты таблиц выходов ставятся заново не реже, с
BALANCE_FILE = os.path.join(config.DATA_DIR, "balance.json")
CTFLUSH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ctflush.py")
DROP_TRIES = 3                  # сколько проходов подряд просить ctflush.py о той же смене пути, пока он не отвечает


class RoutesMixin:
    """Маршрутизация: решения и правила nftables / ip rule (часть Engine)."""

    # ------------------------------------------------- сети за клиентами (app/behind.py)
    def behind_rows(self) -> list[tuple[str, str, str]]:
        """[(сеть, адрес клиента, протокол)] — один раз на список клиентов."""
        seen = getattr(self, "clients", None) or ()
        memo = getattr(self, "_behind_memo", None)
        if memo is None or memo[0] is not seen or memo[1] != len(seen):
            memo = self._behind_memo = (seen, len(seen), behind.plan(self.led) if seen else [])
        return memo[2]

    def behind_job(self) -> dict:
        """Поле "behind" настроек и заданий программам панели; таких клиентов нет — его нет."""
        return {"behind": [[n, ip] for n, ip, _ in rows]} if (rows := self.behind_rows()) else {}

    def pk_by_ip(self) -> dict[str, str]:
        """{адрес клиента: ключ} — для счётчиков по адресу отправителя: и адреса из сетей за клиентом — его."""
        return behind.Keys({c["ip"]: c["public_key"] for c in self.led if c.get("ip")}, self.behind_rows())

    # --------------------------------------------------------------- policy
    @staticmethod
    def who(pk: str | None) -> tuple[str | None, str | None]:
        """О ком спрашивают: ключ клиента → (ключ, None); «@wg» — общая политика протокола (этап 3.1, часть 2) → (None, "wg");
        None — общая политика AmneziaWG → (None, "awg")."""
        if pk and pk.startswith("@"):
            return None, pk[1:] if pk[1:] in protos.PROTOS else "awg"
        return pk or None, None if pk else "awg"

    def proto_of(self, pk: str | None) -> str:
        """Протокол клиента — по серверу, где он записан (list_clients); «@wg» — wg; не известен — AmneziaWG. Словарь — один на
        список клиентов: спрашивают его на каждого клиента по нескольку раз за проход."""
        cid, proto = self.who(pk)
        if cid is None:
            return proto
        cs = getattr(self, "clients", None) or ()
        memo = getattr(self, "_proto_memo", None)
        if memo is None or memo[0] is not cs or memo[1] != len(cs):
            memo = self._proto_memo = (cs, len(cs), {c["public_key"]: c.get("proto") or "awg" for c in cs if c.get("public_key")})
        return memo[2].get(cid, "awg")

    def resolve(self, out: str, st: dict, depth: int = 0, proto: str | None = None):
        """Выход из настроек → фактический: 'direct' (с адреса системы) | Addr (с дополнительного исходящего адреса,
        1.25.0) | 'block' | номер туннеля. proto — чей клиент (этап 3.1, Ч2б.03): «Напрямую» — с основного адреса его протокола,
        и у резерва выхода тоже; None — по пометке выхода (srcaddr.tag), нет её — AmneziaWG (свои запросы панели)."""
        out, tagged = srcaddr.untag(out)
        proto = proto or tagged or "awg"
        if out == "block" or (out == "direct" and not srcaddr.main(st, proto)):
            return out                  # «Напрямую» с адреса системы — как до 1.25.0
        if srcaddr.is_direct(out):
            return self.direct_out(out, st, proto)
        if depth > len(st["upstreams"]):        # круг: каждый выход пройден. Не число — цепочка из восьми кончалась блоком (Я1а.07)
            return "block"
        if out.startswith("up:"):
            u = Store.upstream(st, out[3:])
            if not u:
                return "block"
            if u.get("enabled", True) and getattr(self, "_holding", None) == threading.get_ident():
                # правила до запуска туннелей (_hold_rules): туннелей в новой сети ещё нет, проверка выхода — о
                # прежней сети (контейнер умер посреди прохода, П17) — блок, а не резерв
                return "block"
            if u.get("enabled", True) and srcaddr.bind_of(st, u) != srcaddr.SYSTEM and not self.bind_ok(st, u):
                if self.bind_pending(st, u):
                    # адрес ещё не проверен или его путь ещё не встал (перезапуск сервера, перезагрузка, первый проход):
                    # выход «подключается» — блок, а не резерв (П12 полной проверки 1.25.0, как решения Н1 и Г1)
                    return "block"
                # адрес, с которого выход подключается к своему серверу, не работает: выход — неработающий, его резерв
                return self.resolve(u.get("fallback") or "direct", st, depth + 1, proto)
            known = u["id"] in self.health     # нет записи: проверки ещё не было (первый проход после запуска панели)
            h = self.health.get(u["id"], {})
            if u.get("enabled", True) and h.get("healthy"):
                if not self.over_quota(u):
                    return u["num"]
                return self.resolve(self.quota_target(u), st, depth + 1, proto)
            if u.get("enabled", True) and (not known or h.get("state") == "connecting"):
                # выход только что запущен и ещё не ответил (запуск и обновление панели, перезапуск сервера, правка
                # выхода): обычно это доли секунды — блок, а не резерв, иначе с резервом «Напрямую» клиенты до
                # следующего прохода шли бы мимо выхода. Не ответил за CONNECTING_SECS — резерв, как раньше.
                # Выход без записи — тоже блок: правила до запуска туннелей (_hold_rules) ставятся раньше первой
                # проверки, и с резервом «Напрямую» после запуска панели клиенты 1–2 с шли мимо выхода
                return "block"
            return self.resolve(u.get("fallback") or "direct", st, depth + 1, proto)
        return "block"

    def direct_out(self, out: str, st: dict, proto: str = "awg"):
        """«Напрямую» (основной исходящий адрес) или «Напрямую — адрес» → 'direct' (адрес системы) | Addr | 'block':
        адрес не работает или его путь ещё не стоит (сеть Docker, ip rule, подмена адреса) — блок, а не адрес системы:
        молча с другого адреса ничего не уходит (решение владельца 2026-11-26)."""
        a = srcaddr.split(out)[1] or srcaddr.main(st, proto) or srcaddr.SYSTEM
        if a == srcaddr.SYSTEM:
            return "direct"
        live = getattr(self, "_addr_live", None) or {}
        k = next((k for k, x in live.items() if x.get("ip") == a), None)
        if k is None or not self.addr_ok(a):
            return "block"
        return nftgen.Addr(a, k)

    def bind_ok(self, st: dict, u: dict) -> bool:
        """Выход может подключиться к своему серверу — той дорогой, по которой идёт сейчас (roads.road_ok)."""
        return self.road_ok(st, u, self.on_spare(u))

    def bind_pending(self, st: dict, u: dict) -> bool:
        """Адрес «Подключаться с адреса» выхода ещё не сказал, работает ли: не проверялся, проверяется, или работает,
        а его путь ещё не встал. Не работает (failed, bad) — нет: тогда выход лежит, и действует его резерв."""
        b = srcaddr.bind_of(st, u)
        return b != srcaddr.SYSTEM and not self.bind_ok(st, u) and self.addr_state(b) not in ("failed", "bad")

    def exit_mark(self, st: dict, u: dict) -> int:
        """Метка внешних пакетов, с которой выход запускается: по основной дороге."""
        return self.road_mark(st, u, False)

    def policy_for(self, st: dict, pk: str | None) -> dict:
        """Политика в терминах настроек (до резолва), с учётом настроек клиента. Общая — у каждого протокола своя (этап 3.1,
        часть 2): общие правила, которые для него (Р14), и его «По умолчанию» (protos.route; своей записи нет — AmneziaWG).
        pk — ключ клиента или «@протокол» (who): новый клиент, которого панель ещё не знает."""
        cid, _ = self.who(pk)
        proto = self.proto_of(pk)
        cp = groups.rec(st, cid)            # устройство — выходом и правилами своего клиента (#88)
        if cp.get("rules_mode") == "custom":
            rules = cp.get("rules") or []
        else:
            rules = [r for r in st["routing"]["rules"] if not r.get("protos") or proto in protos.rule_protos(r)]
        default = protos.route(st, proto)["default"]
        # своя балансировка клиента (#93): выход выбирает она, «По умолчанию» — её «Если все выходы недоступны» (как у общей)
        bal = clbal.ids(cp)
        if bal:
            default = cp.get("balance_fb") or "block"
        elif cp.get("outbound") and cp["outbound"] != "inherit":
            default = cp["outbound"]
        rules = [r for r in rules if r.get("enabled", True) and r.get("lists")]
        return {"rules": rules, "proto": proto,
                "default": default, "custom": bool(cp) and (
                    cp.get("rules_mode") == "custom" or cp.get("outbound", "inherit") != "inherit"),
                # выход по умолчанию — общий, и включена балансировка: выход выбирает она; "bal" — выходы своей балансировки клиента
                "balanced": bool(bal) or self.balance_on(st, proto) and cp.get("outbound", "inherit") == "inherit", "bal": bal,
                # правило с балансировкой (1.24.0): выход правила у каждого клиента свой — нужна его политика
                "rbal": any(r.get("balance") for r in rules), "own": cp.get("rules_mode") == "custom"}

    # ---------------------------------------------------------- балансировка
    @staticmethod
    def balance_on(st: dict, proto: str = "awg") -> bool:
        return bool((protos.route(st, proto).get("balance") or {}).get("on"))

    def balance_ids(self, st: dict, proto: str = "awg") -> list[str]:
        """Выходы, отмеченные в балансировке «По умолчанию» протокола (Р16: у каждого своя), — в порядке вкладки «Выходы»."""
        if not self.balance_on(st, proto):
            return []
        skip = set((protos.route(st, proto).get("balance") or {}).get("skip") or [])
        return [u["id"] for u in st["upstreams"] if u["id"] not in skip]

    def balance_members(self, st: dict, proto: str = "awg") -> list[dict]:
        """Рабочие выходы балансировки «По умолчанию» протокола."""
        return self.members_of(st, self.balance_ids(st, proto))

    def members_of(self, st: dict, ids: list[str]) -> list[dict]:
        """Рабочие из выходов ids, в том же порядке: включены, запущены, работают и не исчерпали квоту (иначе resolve вёл бы на
        их резерв). Ширина канала (#89) и ограничения скорости — для расчёта загрузки."""
        ups = {u["id"]: u for u in st["upstreams"]}
        return [{"id": i, "num": u["num"], "up": shaping.mbit(u.get("rate_up")), "down": shaping.mbit(u.get("rate_down")),
                 "width_up": shaping.mbit(u.get("width_up")), "width_down": shaping.mbit(u.get("width_down"))}
                for i in ids if (u := ups.get(i)) and i in self.rt and self.resolve("up:" + i, st) == u["num"]]

    # ------------------------------------------------- балансировка в правиле (1.24.0, #53)
    def rule_members(self, st: dict, r: dict) -> list[dict]:
        """Рабочие выходы балансировки правила — в порядке, отмеченном в правиле."""
        return self.members_of(st, r.get("balance") or [])

    def pending_exits(self, st: dict, ids) -> set[str]:
        """Какие из выходов ids включены и ещё не ответили (только что запущены, проверки ещё не было)."""
        return {u["id"] for u in st["upstreams"] if u["id"] in ids and u.get("enabled", True) and
                (u["id"] not in self.health or self.health[u["id"]].get("state") == "connecting" or self.bind_pending(st, u))}

    def rule_pending(self, st: dict, ids) -> bool:
        """Среди выходов есть такой, который ещё не ответил: пока рабочих нет — блок, а не резерв (решение Н1 и Г1: с резервом
        «Напрямую» клиенты шли бы мимо выхода)."""
        return bool(self.pending_exits(st, ids))

    @staticmethod
    def rule_group(r: dict, pk: str | None, own: bool) -> str:
        """Ключ балансировки правила: общее правило — его id, своё правило клиента — «клиент|id»."""
        return f"{pk}|{r['id']}" if own else r["id"]

    def rule_used(self, st: dict, r: dict, pk: str | None, own: bool) -> int:
        """Трафик правила за месяц (оба направления) для его лимита: общее правило — по всем клиентам с общими
        правилами, своё правило клиента — только его (всех его устройств)."""
        if own and pk:
            return sum(groups.rules_used(st, self.traffic, groups.of(st, pk)).get(r["id"]) or [0, 0])
        return self.traffic.rule_used(r["id"])

    def rule_over(self, st: dict, r: dict, pk: str | None, own: bool) -> bool:
        """Месячный лимит правила исчерпан (1.24.0), и его трафик должен уйти по quota_action (не «только сообщить»)."""
        q = r.get("quota")
        return bool(q) and (r.get("quota_action") or "notify") != "notify" and self.rule_used(st, r, pk, own) >= q

    def rule_out(self, st: dict, r: dict, pk: str | None, own: bool = False) -> tuple[str, bool]:
        """Выход правила для клиента в терминах настроек и «держать открытые соединения на выходе» (Sticky). С
        балансировкой — назначенный ей выход; рабочих выходов нет — резерв правила (balance_fb), а пока какой-то из
        отмеченных выходов только подключается — блок. Лимит правила исчерпан — его quota_action до нового месяца."""
        if self.rule_over(st, r, pk, own):
            return r["quota_action"], False
        if not r.get("balance"):
            return r["outbound"], False
        g = self.rule_group(r, groups.of(st, pk), own)
        cid, _ = self.who(pk)
        uid = ((getattr(self, "rbal_plan", None) or {}).get(g) or {}).get(cid) if cid else \
            (getattr(self, "rbal_new", None) or {}).get(g)
        if uid and uid in r["balance"] and Store.upstream(st, uid):
            return "up:" + uid, True
        if self.rule_pending(st, r["balance"]):
            return "block", False
        return r.get("balance_fb") or "block", False

    # ------------------------------------------------- балансировка ведёт клиента, а не устройство (#88)
    @staticmethod
    def _people(st: dict, pks) -> dict[str, list[str]]:
        """Ключи → {клиент: его ключи}. У клиента из устройств — по порядку устройств: назначение он берёт у первого, у кого оно есть."""
        order = {pk: i for i, pk in enumerate(st.get("devices") or {})}
        out: dict[str, list[str]] = {}
        for pk in sorted(pks, key=lambda pk: order.get(pk, -1)) if order else pks:
            out.setdefault(groups.of(st, pk), []).append(pk)
        return out

    @staticmethod
    def by_client(st: dict, deltas: dict) -> dict:
        """Прирост байт {(выход или правило, ключ): …} → {(…, клиент): …}: устройства клиента вместе."""
        if not st.get("devices"):
            return deltas
        out: dict = {}
        for (x, pk), d in deltas.items():
            have = out.setdefault((x, groups.of(st, pk)), [0, 0])
            have[0], have[1] = have[0] + d[0], have[1] + d[1]
        return out

    def _bal_names(self, st: dict) -> dict[str, str]:
        """Кого с прошлого прохода зовут иначе (Balancer.rename): {ключ устройства: номер клиента}, а у клиента, которого больше нет
        (осталось одно устройство), — {номер: ключ}."""
        names = {pk: d["of"] for pk, d in (st.get("devices") or {}).items()}
        was, self.__dict__["_bal_who"] = self.__dict__.get("_bal_who") or {}, names
        here = {c["public_key"] for c in self.led}
        for pk, cid in was.items():
            if cid not in (st.get("groups") or {}) and pk in here and pk not in names:
                names = {cid: pk, **names}
        return names

    @staticmethod
    def _bal_seed(b: balance.Balancer, who: dict[str, list[str]], was) -> None:
        """Клиент, о котором балансировка ещё не знает (панель перезапущена; получил второе устройство, остался с одним, отделили;
        запись «По умолчанию» протокола появилась или ушла), — на выходе, где были его устройства: was(ключ) → id выхода | None."""
        for k, pks in who.items():
            if k not in b.assign and k not in b.wait and (uid := next((u for pk in pks if (u := was(pk))), None)):
                b.assign[k] = uid

    @staticmethod
    def _spread(plan: dict[str, str], who: dict[str, list[str]]) -> dict[str, str]:
        """{клиент: выход} → {ключ: выход}: у всех устройств клиента выход один."""
        return {pk: plan[k] for k, pks in who.items() if k in plan for pk in pks}

    def _balance_rules(self, st: dict, now: float, names: dict | None = None) -> None:
        """Распределение клиентов правил с балансировкой. У каждого правила (у своего правила клиента — у пары
        «клиент, правило») свой Balancer: клиенты — те, кто идёт по этому правилу, скорость клиента — его трафик по
        правилу (учёт по правилам), загрузка выхода — весь трафик выхода (из основной балансировки)."""
        ips = {c["public_key"] for c in self.led if c.get("ip")}
        own = {pk for pk in ips if groups.rec(st, pk).get("rules_mode") == "custom"}
        general = sorted(ips - own)
        parts = {}
        for r in st["routing"]["rules"]:
            if r.get("balance") and r.get("enabled", True) and r.get("lists"):
                parts[r["id"]] = (r, self._people(st, [pk for pk in general if self.proto_of(pk) in protos.rule_protos(r)]), False)
        for k, pks in sorted(self._people(st, sorted(own)).items()):        # своё правило клиента — одно на все его устройства
            for r in groups.rec(st, k).get("rules") or []:
                if r.get("balance") and r.get("enabled", True) and r.get("lists"):
                    parts[self.rule_group(r, k, True)] = (r, {k: pks}, True)
        recent = self.by_client(st, self.traffic.take_recent_rules())
        old, saved = getattr(self, "rbal", None) or {}, self._bal_load()["rules"]
        self.rbal, plans, news, nums, home = {}, {}, {}, set(), {}
        for g, (r, who, mine) in parts.items():
            b = old.get(g) or balance.Balancer()
            b.rename(names or {})
            # записано по устройствам: у своего правила и имя записи — с ключом устройства, а не с номером клиента
            at = lambda pk, r=r, mine=mine: f"{pk}|{r['id']}" if mine else r["id"]  # noqa: E731
            self._bal_seed(b, who, lambda pk, at=at: (saved.get(at(pk)) or {}).get(pk))
            b.exits = self.balancer.exits                   # выходы у всех балансировок общие: видят решения друг друга
            b.feed_clients({(b.assign.get(k), k): d for (rid, k), d in recent.items() if rid == r["id"]}, now)
            members = self.rule_members(st, r)
            plans[g] = self._spread(b.plan(members, list(who), now, self.pending_exits(st, r["balance"])), who)
            # «клиент, о котором панель ещё не знает» — только у общих правил: своё ему не достаётся никогда, а выбор складывает места всех
            # остальных балансировок — тысяча клиентов со своими правилами держала проход секундами (Я12.01)
            news[g] = None if mine else b.pick(members)
            nums |= {m["num"] for m in members}
            if self.led:                                # ещё не прочитаны — saved не потерять
                self.rbal[g] = b
            for pk, uid in self._spread(b.home(), who).items():
                home.setdefault(at(pk), {})[pk] = uid
            self._bal_said(st, b, "ev.rule_balance_move", rule=r.get("comment") or ", ".join(r.get("lists") or []))
        self.rbal_plan, self.rbal_new, self.rbal_nums, self._rbal_home = plans, news, nums, home

    def _bal_said(self, st: dict, b: balance.Balancer, key: str, **kw) -> None:
        """Балансировка перенесла клиента — событие, один раз."""
        mv, b.last_move = b.last_move, None
        if not mv:
            return
        name = lambda uid: (Store.upstream(st, uid) or {}).get("name", uid)  # noqa: E731
        c = next((x for x in self.clients if x["public_key"] == mv["pk"]), {})
        self.event("info", Msg(key, client=groups.title(st, mv["pk"]) or c.get("name") or c.get("ip") or mv["pk"][:8], **kw,
                               **{"from": name(mv["from"])}, to=name(mv["to"])))

    # кто на каком выходе — через перезапуск панели (#89, владелец 2026-12-19): после каждого обновления сайты видели бы клиента
    # с другого адреса. Файл — не настройки: в копию не идёт, нет его или испорчен — клиенты раздаются заново. Записаны ключи, а не
    # номера клиентов из устройств: один и тот же файл верен, сколько бы устройств у клиента ни стало, пока панели не было
    def _bal_load(self) -> dict:
        saved = self.__dict__.get("_bal_saved")
        if saved is None:
            own = lambda v: {str(k): str(u) for k, u in v.items()}  # noqa: E731
            try:
                with open(BALANCE_FILE, encoding="utf-8") as f:
                    v = json.load(f)
                saved = {"default": own(v["default"]), "rules": {str(g): own(x) for g, x in v["rules"].items()}, "own": own(v.get("own") or {})}
            except (OSError, ValueError, KeyError, AttributeError, TypeError):
                saved = {"default": {}, "rules": {}, "own": {}}
            self.__dict__["_bal_saved"] = saved
        return saved

    def _bal_save(self) -> None:
        now = {"default": self._bal_home, "rules": self._rbal_home, "own": self._own_home}
        if now == self._bal_load():
            return
        try:
            tmp = BALANCE_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({k: v for k, v in now.items() if v or k != "own"}, f)
            os.replace(tmp, BALANCE_FILE)
        except OSError as e:
            log.warning("%s: %s", BALANCE_FILE, e)       # диск полон: назначения живут, пока жива панель
        self.__dict__["_bal_saved"] = now

    def balanced_ids(self, st: dict) -> set[str]:
        """Выходы всех балансировок: «По умолчанию» протоколов, правил (общих и своих) и своих балансировок клиентов."""
        cps = (st.get("clients") or {}).values()
        ids = {u for p, _ in protos.routes(st) for u in self.balance_ids(st, p)} | {u for c in cps for u in clbal.ids(c) or ()}
        for rules in (st["routing"].get("rules") or [], *(c.get("rules") or [] for c in cps)):
            ids.update(u for r in rules for u in r.get("balance") or ())
        return ids

    def bal_wait(self, st: dict) -> set[int]:
        """Номера выходов балансировок, которые ещё подключаются: открытые через них соединения ждут их (nftgen, bal_wait)."""
        ids = self.balanced_ids(st)
        wait = self.pending_exits(st, ids) if ids else ()
        return {u["num"] for u in st["upstreams"] if u["id"] in wait}

    def sticky_nums(self) -> set[int]:
        """Выходы, у которых открытые соединения держатся на выходе (Sticky): рабочие выходы основной балансировки, балансировок в
        правилах и своих балансировок клиентов. Одинаково для nftables, sniproxy.py и DNS на сервере (nftgen.layout)."""
        return set(self.bal_nums) | set(getattr(self, "rbal_nums", None) or ()) | set(getattr(self, "own_nums", None) or ())

    def _balance(self, st: dict) -> None:
        now = clock()
        keep = bool(self.led)               # клиенты ещё не прочитаны — не «клиентов нет»: файл не трогать
        names, saved = self._bal_names(st), self._bal_load()
        self.balancer.rename(names)
        try:
            self._balance_rules(st, now, names)
        except Exception:  # noqa: BLE001  — без распределения правила идут на свой резерв, остальное как обычно
            log.exception("rule balance")
            keep = False
            self.rbal, self.rbal_plan, self.rbal_new, self.rbal_nums = {}, {}, {}, set()
        # балансировка у каждой записи «По умолчанию» своя (Р16, С15): протокол без своей записи — вместе с AmneziaWG, как было.
        # Скорости выходов и клиентов — общие: загрузка выхода — весь его трафик, чей бы он ни был
        was, was_own = getattr(self, "_bals", None) or {}, getattr(self, "_own_bals", None) or {}
        pks: dict[str, list[str]] = {}
        mine: list[str] = []
        own = {p for p, _ in protos.routes(st)}
        for c in self.led:
            if c.get("ip") and (pol := self.policy_for(st, c["public_key"]))["balanced"]:
                (mine if pol["bal"] else pks.setdefault(pol["proto"] if pol["proto"] in own else "awg", [])).append(c["public_key"])
        self._bals, self.bal, self.bal_by, home = {}, {}, {}, {}
        lead: dict[str, tuple] = {}             # клиент → (выход, где он записан) у записи, которая решила раньше
        for p in sorted(own, key=protos.PROTOS.index):
            b = self.balancer if p == "awg" else was.get(p) or balance.Balancer()
            if p != "awg":
                b.exits, b.client_avg = self.balancer.exits, self.balancer.client_avg
                b.rename(names)
                self._bals[p] = b
            who = self._people(st, pks.get(p, []))
            ids = self.balance_ids(st, p)
            members = self.members_of(st, ids)
            live = {m["id"] for m in members}
            # устройства клиента под разными записями: выход, выбранный первой, — и у остальных, если он среди их выходов (один адрес
            # для сайтов); решает и переносит она одна
            led = {k: lead[k] for k in who if k in lead and lead[k][0] in live}
            rest = {k: v for k, v in who.items() if k not in led}
            self._bal_seed(b, rest, saved["default"].get)
            plan = b.plan(members, list(rest), now, self.pending_exits(st, ids))
            at = b.home()
            for k in rest:
                if k in plan:
                    lead.setdefault(k, (plan[k], at.get(k)))
            self.bal.update(self._spread({**plan, **{k: x[0] for k, x in led.items()}}, who))
            home.update(self._spread({**at, **{k: x[1] for k, x in led.items() if x[1]}}, who))
            self.bal_by[p] = {"new": b.pick(members), "nums": {m["num"] for m in members}, "members": [m["id"] for m in members]}
            self._bal_said(st, b, "ev.balance_move")
        self.bal_new = self.bal_by["awg"]["new"]
        self.bal_nums = set().union(*(x["nums"] for x in self.bal_by.values()))
        # свои балансировки клиентов (#93): у каждого своя, скорости и выходы — те же, что у «По умолчанию»
        self._own_bals, self.own_bal, self.own_nums, at_own = {}, {}, set(), {}
        for k, devs in sorted(self._people(st, mine).items()):
            ids, b = clbal.ids(groups.rec(st, k)), was_own.get(k) or balance.Balancer()
            b.exits, b.client_avg = self.balancer.exits, self.balancer.client_avg
            self._own_bals[k] = b
            self._bal_seed(b, {k: devs}, saved["own"].get)
            members = self.members_of(st, ids)
            self.own_bal.update(self._spread(b.plan(members, [k], now, self.pending_exits(st, ids)), {k: devs}))
            self.own_nums |= {m["num"] for m in members}
            at_own.update(self._spread(b.home(), {k: devs}))
            self._bal_said(st, b, "ev.balance_move")
        self._bal_home, self._own_home = home, at_own
        if keep:
            self._bal_save()

    def bal_of(self, st: dict, proto: str) -> dict:
        """Балансировка, по которой идут клиенты протокола «как у всех» (его запись или AmneziaWG): {"new": выход для нового
        клиента, "nums": номера рабочих выходов}."""
        by = getattr(self, "bal_by", None) or {}
        p = proto if protos.own_route(st, proto) is not None else "awg"
        if p in by:
            return by[p]
        return {"new": self.bal_new, "nums": self.bal_nums} if p == "awg" else {"new": None, "nums": set()}

    def default_out(self, st: dict, pk: str | None, pol: dict | None = None) -> str:
        """Выход по умолчанию клиента в терминах настроек: при балансировке — выход, который она
        назначила ('up:<id>'), иначе — из политики (а если все выходы балансировки лежат —
        выход по умолчанию: он же запасной)."""
        pol = pol or self.policy_for(st, pk)
        if pol.get("balanced"):
            cid, _ = self.who(pk)
            proto = pol.get("proto") or "awg"
            if pol.get("bal"):                  # своя балансировка клиента (#93)
                uid = (getattr(self, "own_bal", None) or {}).get(cid)
                return "up:" + uid if uid in pol["bal"] and Store.upstream(st, uid) else \
                    "block" if self.rule_pending(st, pol["bal"]) else pol["default"]
            uid = self.bal.get(cid) if cid else self.bal_of(st, proto)["new"]
            if uid and Store.upstream(st, uid):
                return "up:" + uid
            # рабочих выходов балансировки нет, а какой-то из отмеченных только подключается (запуск панели, проверки ещё
            # не было): блок, а не запасной выход — с запасным «Напрямую» клиенты шли бы мимо выходов (решения Н1, Г1)
            skip = set((protos.route(st, proto).get("balance") or {}).get("skip") or [])
            if self.rule_pending(st, {u["id"] for u in st["upstreams"] if u["id"] not in skip}):
                return "block"
        return pol["default"]

    @staticmethod
    def domain_lists(st: dict) -> set[str]:
        return {l["id"] for l in st["lists"] if l.get("kind") == "domains"}

    def labels_on(self) -> bool:
        """Учёт трафика по правилам (1.24.0) действует: ядро цели приняло метки соединений (_probe_labels)."""
        return getattr(self, "_labels", None) is True

    def _probe_labels(self, t: system.Target) -> bool:
        """Умеет ли ядро цели метки соединений (ct label) и наборы с номером правила: `nft -c` — проверка ядром без
        применения. Нет (OpenVZ/LXC, урезанные сборки) — учёта по правилам нет, остальное работает как раньше."""
        if config.DRY_RUN:
            return True
        path = os.path.join(RUN_DIR, "labels-probe.nft")
        with open(path, "w") as f:
            f.write("table ip awgr_probe {\n\tset s {\n\t\ttype ipv4_addr . mark\n\t\tflags dynamic\n\t}\n"
                    "\tchain c {\n\t\tct label set 1\n\t\tct label 1 update @s { ip saddr . 0x1 counter }\n\t}\n}\n")
        p = t.ns(["nft", "-c", "-f", path], check=False, timeout=30)
        if p.returncode != 0:
            log.info("rule traffic: no conntrack labels here: %s", (p.stderr or p.stdout or "").strip()[-200:])
        return p.returncode == 0

    def limits_on(self) -> bool:
        """Ограничение скорости правил (1.24.0) действует: метки соединений есть, а ядро не отказало в «limit»."""
        return self.labels_on() and getattr(self, "_rlim_ok", None) is not False

    def rule_limits(self, st: dict) -> dict[str, tuple[int, float | None, float | None]]:
        """Ограничения скорости правил: {ключ правила (rule_group): (номер j, к клиентам, от клиентов — Мбит/с)}.
        Номер у правила тот же, пока оно с ограничением (_rlim_ids между проходами): метка j остаётся на открытых
        соединениях, и новое правило на освободившемся номере ограничивало бы их чужим пределом. Номер ушедшего правила
        занимается снова не раньше следующего прохода. Больше RULE_LIM_MAX правил — у лишних ограничения нет."""
        if not self.limits_on():
            return {}
        want: list[tuple[str, float | None, float | None]] = []

        def add(key: str, r: dict) -> None:
            d, u = shaping.mbit(r.get("rate_down")), shaping.mbit(r.get("rate_up"))
            if (d or u) and r.get("enabled", True) and r.get("lists"):
                want.append((key, d, u))
        for r in st["routing"]["rules"]:
            if r.get("id"):
                add(r["id"], r)
        for pk in sorted({groups.of(st, c["public_key"]) for c in self.led if c.get("ip")}):
            cp = st["clients"].get(pk) or {}
            if cp.get("rules_mode") == "custom":
                for r in cp.get("rules") or []:
                    if r.get("id"):
                        add(f"{pk}|{r['id']}", r)
        prev = getattr(self, "_rlim_ids", None)
        if prev is None:
            prev = self._rlim_ids = {}
        busy = set(prev.values())
        ids = {k: prev[k] for k, _, _ in want if k in prev}
        # новые номера — по кругу, с места после последнего выданного: освободившийся номер снова выдаётся не скоро, а
        # открытые соединения ушедшего правила (метки соединения не снимаются) не попадают под чужой предел
        start, lost = getattr(self, "_rlim_next", 0), 0
        out = {}
        for k, d, u in want:
            if k not in ids:
                j = next((x for x in ((start + n) % config.RULE_LIM_MAX for n in range(config.RULE_LIM_MAX))
                          if x not in busy), None)
                if j is None:
                    lost += 1
                    continue
                ids[k] = j
                busy.add(j)
                start = (j + 1) % config.RULE_LIM_MAX
            out[k] = (ids[k], d, u)
        self._rlim_next = start
        if lost and not getattr(self, "_rlim_full", False):
            # больше RULE_LIM_MAX ограничений (свои правила многих клиентов): у лишних ограничения нет — сказать один раз
            self.event("warn", Msg("ev.rlim_full", n=lost, max=config.RULE_LIM_MAX))
        self._rlim_full = bool(lost)
        prev.clear()
        prev.update(ids)
        return out

    def _policies(self, st: dict, labels: bool | None = None) -> tuple[dict, dict]:
        """Общая и личные политики для nftables, sniproxy.py и DNS: общая AmneziaWG и {IP клиента: политика}; «@wg», «@socks»
        среди ключей — общие политики остальных включённых протоколов (этап 3.1, часть 2): по ним идёт клиент, которого панель ещё
        не знает, — по «По умолчанию» своего протокола, а не AmneziaWG (nftgen.layout, generate: groups). Правила по адресам — с выходом
        после резолва; правила со списками доменов — отдельно (их выход резолвит sniproxy-конфиг).
        labels (по умолчанию — labels_on): у политики номера её правил (slots — у правил по адресам, dslots — по
        доменам; номер — место правила среди включённых правил клиента) для учёта трафика по правилам.
        В проходе (reconcile, после балансировки) — один раз на набор входов: посредник, DNS и правила спрашивали их
        3–4 раза (проверка 1.25.0); правила «до панели» (_holding) — всегда заново."""
        if labels is None:
            labels = self.labels_on()
        memo, key = getattr(self, "_pol_memo", None), None
        if memo and memo["st"] is st and memo["tid"] == threading.get_ident() \
                and getattr(self, "_holding", None) is None:
            key = (labels, self.limits_on())
            if key in memo["v"]:
                return memo["v"][key]
        dl = self.domain_lists(st)
        rl = self.rule_limits(st) if labels else {}

        def conv(pol: dict, pk: str | None) -> dict:
            ip_rules, dom, dns, slots, dslots, lims, dlims = [], [], [], [], [], [], []
            proto = pol["proto"]
            keep = False          # правило по сайтам с ограничением скорости или лимитом: посредник нужен, чтобы их считать
            for k, r in enumerate(pol["rules"]):
                own = pol.get("own", False)
                out, sticky = self.rule_out(st, r, pk, own)
                lim = rl.get(self.rule_group(r, groups.of(st, pk), own) if r.get("id") else "", (None,))[0]
                if any(lid in dl for lid in r["lists"]):
                    if out == "block" and (r.get("outbound") != "block" or r.get("balance")):
                        out = HELD              # блок временный, а не по правилу: DNS должен их различать (Ч6.23)
                    out = srcaddr.tag(st, out, proto)       # «Напрямую» — с основного адреса протокола (Ч2б.03)
                    dom.append(([lid for lid in r["lists"] if lid in dl], out))
                    dns.append((dom[-1][0], out, list(r.get("dns") or ())))
                    dslots.append(k)
                    dlims.append(lim)
                    keep = keep or lim is not None or bool(labels and r.get("quota"))
                else:
                    eff = self.resolve(out, st, proto=proto)
                    # балансировка в правиле: соединение держится на выходе, пока тот среди рабочих (как у «По умолчанию»)
                    ip_rules.append((r["lists"], nftgen.Sticky(eff) if sticky and isinstance(eff, int)
                                     and eff in (getattr(self, "rbal_nums", None) or ()) else eff))
                    slots.append(k)
                    lims.append(lim)
            default = self.resolve(self.default_out(st, pk, pol), st, proto=proto)
            # правила по доменам, которые ведут туда же, куда всё остальное, ничего не меняют —
            # но включили бы перехват всего HTTPS/HTTP клиента посредником. Только если и правила по
            # адресам ведут туда же: домен проверяется раньше них и мог бы увести сайт мимо правила по
            # адресу. Так готовые правила страны на новой установке («всё — напрямую») не включают перехват
            plain = int(default) if isinstance(default, int) else default
            # «По умолчанию — Блокировать»: путь имён такого клиента — не отказ, а как правила вели бы к серверам DNS (dns_path,
            # #65). Правило, чей выход закрыт сейчас, а не по настройке (лежит, подключается, лимит), остаётся ради отказа его
            # именам: выброшенное, оно спрашивало бы их прямо с сервера (Ч6.23, Ш3.01). У остальных путь клиента — тот же отказ
            held = pol["default"] == "block" and not pol.get("balanced") and \
                any(o != "block" and self.resolve(o, st) == "block" for _, o in dom)
            if dom and not keep and not held and all(self.resolve(o, st) == plain for _, o in dom) and \
                    all((int(o) if isinstance(o, int) else o) == plain for _, o in ip_rules):
                dom, dslots, dlims = [], [], []
            if pol.get("balanced") and isinstance(default, int) and default in (
                    self.own_nums if pol.get("bal") else self.bal_of(st, proto)["nums"]):
                default = nftgen.Sticky(default)     # открытые соединения не переезжают
            # «dns» — все правила по сайтам по порядку со своим DNS (engine/dns.py), только если он у кого-то
            # задан; не выбрасываются вместе с dom выше: правило, ведущее туда же, нужно ради своего DNS
            out = {"rules": ip_rules, "default": default, "domain": dom,
                   "dns": dns if any(x[2] for x in dns) else []}
            if labels:
                out["slots"], out["dslots"] = slots, dslots
                if any(x is not None for x in lims + dlims):      # без ограничений ключи политик — прежние
                    out["lims"], out["dlims"] = lims, dlims
            return out

        gp = conv(self.policy_for(st, None), None)
        cps = {"@" + p: conv(self.policy_for(st, "@" + p), "@" + p) for p in protos.PROTOS if p != "awg" and protos.is_on(st, p)}
        for c in self.led:
            if not c.get("ip"):
                continue
            pol = self.policy_for(st, c["public_key"])
            if pol["custom"] or pol["balanced"] or pol.get("rbal"):
                cps[c["ip"]] = conv(pol, c["public_key"])
        if key is not None:
            memo["v"][key] = (gp, cps)
        return gp, cps

    def _up_list(self, st: dict) -> list[dict]:
        ups = []
        for u in st["upstreams"]:
            if u["id"] in self.rt:
                try:
                    pc = self.parsed(u)
                except Exception:  # noqa: BLE001
                    continue
                # QUIC через SOCKS5 — только с галочкой: многие прокси без UDP, и браузер ждал бы
                # QUIC впустую, прежде чем перейти на TCP
                ups.append({"num": u["num"], "snat": pc.address, "mtu": pc.mtu,
                            "no_quic": pc.kind == "socks5" and not u.get("quic"),
                            **({"sox": self.sox_ports(u["id"])} if pc.kind == "socks5" else {})})
        return ups

    def build_ruleset(self, t: system.Target, st: dict, sniff_port: int | None = None, quic: bool = False,
                      hold: bool = False, sni_wait: bool = False, iface: str | None = None) -> str:
        """quic — первые пакеты QUIC клиентов с правилами по доменам в очередь sniproxy.py (если
        ядро это умеет — иначе QUIC у них блокируется, как раньше). hold — как будто ни одного туннеля
        ещё нет (правила «до панели», _save_hold): трафик на выходы — в блок, «напрямую» — напрямую. Правила «до
        панели» — без меток учёта по правилам: их ставит nft самого сервера, а ядро и nft там могут их не знать.
        sni_wait (и hold) — посредника нет, потому что нет панели: правила до туннелей (_hold_rules), остановка
        панели (shutdown); у клиентов с правилами по доменам TCP 80/443 и QUIC — в блок (З2); так же, когда посредник
        не смог запуститься (_sync_sni ставит _sni_wait, Л1.09). Работающий посредник, который упал и ждёт паузу
        (_sync_sni → None без _sni_wait), — не здесь: там правила по доменам не действуют, как раньше (З2)."""
        labels = self.labels_on() and not hold
        gp, cps = self._policies(st, labels)
        used = {lid for p in [gp, *cps.values()] for l, _ in p["rules"] for lid in l}
        lst = {lid: self._cidrs(lid) for lid in used}
        if not hold and iface is None:
            self._lists_now = lst               # с чем набор: что в списках сменилось — _run_drops
        # iface — для файла «до панели» маршрутизатора: имя интерфейса связи подставляет его router.sh (routernet.LINK_TOKEN).
        # Режим хоста с сервером WireGuard (этап 2.2, часть 3): клиенты — с двух интерфейсов, «видят друг друга» — у
        # каждого своё, между ними — никогда; выключенный WireGuard — его интерфейс закрыт
        names = system.client_ifaces(t) if iface is None else [iface]
        c2c = self.c2c(st)
        if len(names) > 1 or (iface is None and config.SOCKS_IFACE in names):
            # у каждого интерфейса — его протокола (вход SOCKS5 на хосте, часть 3в2: его пользователи друг друга не видят)
            proto_of = {config.WG_IFACE: "wg", config.SOCKS_IFACE: "socks"}
            c2c = {n: self.c2c(st, proto_of.get(n, "awg")) for n in names}
        return nftgen.generate(names, lst, [] if hold else self._up_list(st), gp, cps,
                               sniff_port,
                               frozenset() if hold else self.sticky_nums(),
                               quic=quic,
                               strict=sniff_port is None and self.strict(st), slots=self._sniff_slots, labels=labels,
                               limits=self.limit_rates(st) if labels else None, shared=() if hold else self._shared,
                               # правила «до панели» — без путей адресов: после перезагрузки их ip rule ещё нет
                               addrs=None if hold else (getattr(self, "_addr_live", None) or {}),
                               dns_to=self.dns_targets(t, st), sni_wait=sniff_port is None and (hold or sni_wait),
                               docker=self.docker_block(t, st), link=self.link_info(t),
                               c2c=c2c, closed_ifaces=system.closed_ifaces(t) if iface is None else (),
                               own_nets=self.own_nets(t), hold=hold, groups=self.proto_groups(t),
                               late=() if hold else self._tunnel_ips(st),
                               bal_wait=() if hold else self.bal_wait(st),
                               host_nft=getattr(t, "kind", None) == "host", behind=self.behind_rows(),
                               sox_reject=(getattr(self, "_sox_kernel", None) or ("", "reject"))[1] != "drop")

    @staticmethod
    def proto_groups(t: system.Target) -> list[tuple[str, str, str]]:
        """Как в правилах отличить клиентов протокола (system.client_groups): подсеть в маршрутизаторе, интерфейс на хосте."""
        try:
            return [g for g in system.client_groups(t) if all(isinstance(x, str) for x in g)]
        except Exception:  # noqa: BLE001 — цели нет, подделка теста: одна общая политика, как было
            return []

    def proto_nets(self, t: system.Target) -> dict[str, str]:
        """Подсеть клиентов каждого протокола — для посредника и DNS, которые видят только адрес клиента."""
        if getattr(t, "kind", None) == "router":
            return {p: v for p, how, v in self.proto_groups(t) if how == "net"}
        return {p: n for p, _, n in self.listen_addrs(t)}

    @staticmethod
    def c2c(st: dict, proto: str = "awg") -> bool:
        """«Клиенты видят друг друга» (проверка Ф, Ф1-04): у новых установок — нет (DEFAULT_STATE), у тех, кто обновился
        (поля нет) — да, как было до 1.27.0. У WireGuard — своя настройка (`settings.wg.client_to_client`): сервер новый,
        видеть друг друга его клиентам раньше было нечем — по умолчанию нет (этап 2.2). Между клиентами AmneziaWG и
        WireGuard — никогда (разные входы). Галочка у каждого протокола — `PUT /api/server` (этап 2.3, protos.c2c)."""
        return protos.c2c(st, proto)

    @staticmethod
    def own_nets(t: system.Target) -> list[str]:
        """Подсети клиентов всех серверов цели — из их конфигов на диске, а не с живого интерфейса: к ним пакет клиента
        уходит только в интерфейс клиентов (nftgen, own_nets; проверка Ц, Ц2-02). Не прочиталась — её нет в списке."""
        if getattr(t, "kind", None) == "router":
            out = [n for n, _ in system.input_nets(t)]
            if system.awg_is_off(t):
                # выключенный AmneziaWG (этап 2.3, часть 1б): его подсети нет среди входов, но она его — и с диска: пакет
                # клиента WireGuard к ней (DNS к 10.8.1.1) — в отказ, а не маршрутом по умолчанию наружу (Ц2-02)
                try:
                    out += [n for n in [t.client_net()] if n and n not in out]
                except Exception:  # noqa: BLE001
                    pass
            return out
        out = [system._client_net(system.server_of(t))]
        if getattr(t, "kind", None) == "host":
            # и сервера WireGuard на хосте, и входа SOCKS5 (этап 2.4, часть 3в2): к пользователям прокси — только в его кабель
            out += [n for n in (getattr(t, "wg_net", None), getattr(t, "socks_net", None)) if isinstance(n, str)]
        return [n for n in out if n]

    @staticmethod
    def link_info(t: system.Target) -> dict | None:
        """Режим контейнера (1.27.0): подсети клиентов и сеть связи маршрутизатора для nftgen (c_link, c_link_nat)."""
        if getattr(t, "kind", None) != "router":
            return None
        # подсети всех входов (AmneziaWG и WireGuard — этап 2.2): протокол клиента в маршрутизаторе — по подсети
        return {"subnets": [n for n, _ in system.input_nets(t)], "net": t.link["subnet"]}

    DOCKER_NETS_EVERY = 60          # с: сети Docker сервера перечитываются не чаще

    def docker_block(self, t: system.Target, st: dict) -> dict | None:
        """Сети Docker этого сервера для nftgen (Л1.08): закрыты клиентам, а с галочкой «Клиенты видят контейнеры Docker
        этого сервера» (settings.docker_visible; с 1.27.0 — у каждого протокола своя, С10) — open, открыты; и так и так
        перенаправленное Docker в свой контейнер идёт к нему, а не в выход (У6). None — сетей нет. Список — у самого Docker (раз в DOCKER_NETS_EVERY; не ответил —
        прежний), без сетей, пересекающихся с сетью клиентов VPN."""
        if config.DRY_RUN:
            return None
        now = time.time()
        got = getattr(self, "_dock", None)
        if got is None or now - got[0] >= self.DOCKER_NETS_EVERY:
            try:
                nets, dns = system.docker_nets()
                got = self._dock = (now, nets, dns)
            except (system.SysError, OSError) as e:
                log.info("docker networks: %s", e)
                got = self._dock = (now, *(got[1:] if got else ([], [])))
        try:
            la = self.tunnel_addr(t)
            own = [ipaddress.ip_network(x, strict=False) for x in self.client_subnets(t, la)]
        except (ValueError, TypeError, OSError):
            own = []
        nets = [n for n in got[1] if not any(ipaddress.ip_network(n).overlaps(o) for o in own)]
        if not nets:
            return None
        # галочка у каждого протокола (С10): у всех клиентов одно — как до 1.27.0 (тот же текст правил), иначе закрыто
        # только клиентам протоколов без неё — по подсети (маршрутизатор) или интерфейсу сервера (хост)
        opened = {p: bool(protos.get(st, p, "docker_visible")) for p in protos.PROTOS}
        groups = system.client_groups(t)
        vals = {opened.get(p, False) for p, _, _ in groups} or {opened["awg"]}
        if len(vals) == 1:
            return {"nets": nets, "dns": got[2], "open": vals.pop()}
        return {"nets": nets, "dns": got[2], "open": False,
                "closed": [(kind, v) for p, kind, v in groups if not opened.get(p, False)]}

    def docker_started(self) -> None:
        """Запустился контейнер (событие Docker): новая служба со своей сетью или перезапуск AmneziaDNS. Список сетей —
        сразу, а не через DOCKER_NETS_EVERY: иначе новая служба до минуты была открыта клиентам, а DNS приложения до
        минуты закрыт (Т8). Изменился — проход; не изменился — ничего (контейнеры на сервере запускаются часто)."""
        got = getattr(self, "_dock", None)
        if got is None:
            return
        try:
            nets, dns = system.docker_nets()
        except (system.SysError, OSError) as e:
            log.info("docker networks: %s", e)
            return
        if (nets, dns) != (got[1], got[2]):
            self._dock = (time.time(), nets, dns)
            self.wake.set()

    def dns_targets(self, t: system.Target, st: dict):
        """Куда перенаправлять обычный DNS клиентов (П5), пока включён «DNS на сервере» — у клиентов всех протоколов (один
        DNS, владелец 2026-12-10 12:29). → None — выключен; адрес — у всех один (прежний текст одной строкой);
        {интерфейс: адрес | None}. Режим хоста — запросы клиентов с интерфейса сервера к его адресу (этап 2.3, часть 1в:
        программа слушает адреса всех включённых серверов; None — адреса пока нет: к известному — мимо перехвата запрос не
        уйдёт). Режим контейнера — программа в маршрутизаторе, клиенты всех входов приходят по связи: один адрес (основной
        перехват — страж входа, это — вторая линия). Демо и подделки тестов — как было (адрес AmneziaWG)."""
        from .dns import pdns_on
        if not pdns_on(st):
            return None
        kind = getattr(t, "kind", None)
        if config.DRY_RUN or kind not in ("host", "router"):
            return self.dns_redirect(t, st)
        if kind == "router":
            return (getattr(t, "link", None) or {}).get("router") or None
        try:
            groups = system.client_groups(t)
        except Exception:  # noqa: BLE001
            groups = []
        try:
            addrs = {p: a for p, a, _ in self.listen_addrs(t)}
        except Exception:  # noqa: BLE001
            addrs = {}
        out = {v: addrs.get(p) for p, how, v in groups if how == "iface"}
        if out and not any(out.values()):
            fb = self._dns_fallback(t)          # адреса нет ни у одного (серверы поднимаются) — адрес AmneziaWG из конфига
            out = {k: fb for k in out} if fb else {}
        return out or None

    def dns_redirect(self, t: system.Target, st: dict) -> str | None:
        """Куда перенаправлять DNS клиентов AmneziaWG (П5) — демо, подделки тестов: адрес сервера в туннеле, пока у него
        включён «DNS на сервере», — и когда dnsproxy.py сейчас не работает (панель перезапускается): имена тогда не
        разрешаются, но и мимо не уходят."""
        if not st["settings"].get("panel_dns"):
            return None
        return self._dns_fallback(t)

    def _dns_fallback(self, t: system.Target) -> str | None:
        """Адрес сервера AmneziaWG в туннеле: с интерфейса, а у интерфейса ещё нет адреса (сервер поднимается) — тот, что у
        него будет, из Address конфига сервера: иначе до следующего прохода DNS клиентов шёл бы куда угодно мимо выхода
        (независимая проверка исправлений З)."""
        try:
            la = self.tunnel_addr(t)
        except Exception:  # noqa: BLE001 — интерфейса ещё нет (сервер поднимается)
            la = None
        if la:
            return la[0]
        from .. import awgserver, users
        try:
            return users.panel_dns_addr(awgserver.parse(t.read_file(t.conf_path) or ""))
        except Exception:  # noqa: BLE001
            return None

    def guard_dns(self, t: system.Target, st: dict) -> str | None:
        """Режим контейнера: куда страж входа ведёт порт 53 своих клиентов — адрес маршрутизатора (там на 53 — программа DNS
        на сервере всех протоколов), пока включён «DNS на сервере»; выключен — None."""
        from .dns import pdns_on
        ra = (getattr(t, "link", None) or {}).get("router")
        return ra if ra and pdns_on(st) else None

    def limit_rates(self, st: dict) -> dict[int, tuple[int, int]]:
        """Ограничения скорости правил для nftgen: {номер j: (к клиентам, от клиентов) байт/с; 0 — без ограничения}."""
        bps = lambda m: int(m * 125_000) if m else 0  # noqa: E731
        return {j: (bps(d), bps(u)) for j, d, u in self.rule_limits(st).values()}

    @staticmethod
    def strict(st: dict) -> bool:
        """«Правила по доменам не работают — блокировать весь трафик их клиентов» (routing.strict)."""
        return bool((st.get("routing") or {}).get("strict"))

    def strict_blocked(self, st: dict, sniff: int | None) -> bool:
        """Блок из-за неработающих правил по доменам сейчас действует: галочка, есть клиенты с
        правилами по доменам, а посредника нет."""
        if sniff is not None or not self.strict(st):
            return False
        return self.domain_rules_on(st)

    def domain_rules_on(self, st: dict) -> bool:
        """Есть клиенты, у которых правила по доменам что-то меняют (им нужен посредник)."""
        gp, cps = self._policies(st)
        return any(p.get("domain") for p in [gp, *cps.values()])

    def _drop_old_dom(self, t) -> None:
        """Таблица «фильтра по DNS» прежнего выпуска (nftgen.OLD_DOM_TABLE; фильтр убран в 1.27.0, решение владельца
        2026-12-05) — прочь, раз на цель: в режиме хоста она остаётся на самом хосте после обновления с 1.26.0, и её цепочка
        ставила бы пакетам клиентов к адресам старого набора бит, который правила панели больше не снимают. Зовётся после
        своего набора правил: до него стоит прежний, которому эта таблица нужна."""
        if getattr(self, "_old_dom_key", None) == t.key or config.DRY_RUN:
            return
        try:
            t.ns(["nft", "delete", "table", "ip", nftgen.OLD_DOM_TABLE], check=False)
        except Exception:  # noqa: BLE001  — следующая цель попробует снова
            log.exception("old DNS filter table")
            return
        self._old_dom_key = t.key

    def quic_wanted(self, sniff: int | None) -> bool:
        """Очередь QUIC в наборе правил: посредник работает и поднял её, а ядро её принимает."""
        if sniff is None or self._quic_nft is False:
            return False
        return config.DRY_RUN or (self.sni_stats().get("quic") == "on")

    # ------------------------------------------------- ручная смена пути: обрыв соединений (1.25.0)
    def detour(self, st: dict, u: dict) -> str | None:
        """Куда клиентов выхода ведёт сейчас не он сам: его «Если не работает» или «Лимит исчерпан». None — ведёт он или ещё
        подключается (как resolve)."""
        if not u.get("enabled", True):
            return u.get("fallback") or "direct"
        if u["id"] in self.pending_exits(st, {u["id"]}):
            return None
        if self.bind_ok(st, u) and (self.health.get(u["id"]) or {}).get("healthy"):
            return self.quota_target(u) if self.over_quota(u) else None
        return u.get("fallback") or "direct"

    def path_sig(self, st: dict, out: str, proto: str = "awg", down=frozenset()) -> str:
        """Выход в настройках → строка пути: «Напрямую» — с адресом (основной протокола сейчас), чтобы смена основного тоже
        была сменой пути; балансировка — её выходы и резерв (кого из них выбрала она сама — не смена). down — выходы, которых нет
        ни «до», ни «после»: путь — и то, куда вместо них (Щ4.10)."""
        if srcaddr.is_direct(out):
            return srcaddr.PFX + (srcaddr.split(out)[1] or srcaddr.main(st, proto) or srcaddr.SYSTEM)
        if out[3:] in down:
            u = Store.upstream(st, out[3:])
            return f"{out}>{self.path_sig(st, self.detour(st, u) or out, proto, down - {out[3:]})}"
        return str(out)

    def paths(self, st: dict, down=frozenset()) -> dict[str, dict]:
        """Пути клиентов в терминах настроек: {IP: {"rules": [[списки, путь]] — по адресам, "drules": — по доменам,
        "default": путь}}. Сравнение «до» и «после» сохранения — что поменял человек (note_change)."""
        dl = self.domain_lists(st)
        out = {}
        for c in getattr(self, "led", None) or []:
            if not c.get("ip"):
                continue
            pol = self.policy_for(st, c["public_key"])
            proto = pol["proto"]
            rules, drules = [], []
            for r in pol["rules"]:
                if r.get("balance"):
                    sig = f"bal:{','.join(r['balance'])}|{self.path_sig(st, r.get('balance_fb') or 'block', proto, down)}"
                else:
                    sig = self.path_sig(st, r["outbound"], proto, down)
                (drules if any(lid in dl for lid in r["lists"]) else rules).append([list(r["lists"]), sig])
            if pol.get("bal"):
                default = f"bal:{','.join(pol['bal'])}|{self.path_sig(st, pol['default'], proto, down)}"
            elif pol.get("balanced"):
                skip = ",".join(sorted((protos.route(st, proto).get("balance") or {}).get("skip") or []))
                default = f"bal:-{skip}|{self.path_sig(st, pol['default'], proto, down)}"
            else:
                default = self.path_sig(st, pol["default"], proto, down)
            out[c["ip"]] = {"rules": rules, "drules": drules, "default": default}
        return out

    def note_change(self, old: dict, new: dict, exits=()) -> bool:
        """Сохранили выход или адрес правила, «По умолчанию», клиента (вручную) или кончился месячный лимит (limit_reached):
        соединения, у которых путь стал другим, оборвутся после того, как встанут новые правила (_run_drops), — иначе открытые
        соединения шли бы новым путём с прежней подменой адреса (зависали) или доживали на старом (посредник, решения QUIC).
        Перенос балансировкой и переход на резерв сюда не попадают: они не сохраняют настроек. Сам резерв («Если не работает»)
        — часть пути, только пока выхода нет и «до», и «после»: у работающего его правка ничего не меняет (Щ4.10). Списки
        сравниваются по содержимому отдельно, когда встанут их правила (_run_drops). exits — выходы, чьи открытые
        соединения закрыть все, каким бы путём они туда ни попали. True — такие соединения могут быть."""
        gone = [{u["id"] for u in st.get("upstreams") or () if self.detour(st, u) is not None} for st in (old, new)]
        a, b = (self.paths(st, frozenset(gone[0] & gone[1])) for st in (old, new))
        changed = {ip: {"old": a[ip], "new": b[ip]} for ip in a.keys() & b.keys() if a[ip] != b[ip]}
        if not changed and not exits:
            return False
        # очередей две: записи conntrack (_run_drops) и соединения посредника (_sni_drops). Каждая убирает смену сама, когда её
        # отдала: с одной на двоих первый из трёх подряд сохранённых клиентов до посредника не доходил (Ш3.02)
        self._queue_drops(("_drops", "_drops_sni"), changed, exits)
        return True

    def _queue_drops(self, queues, changed: dict, exits) -> None:
        """Смены пути клиентов (changed) и выходы, чьи соединения закрыть, — в очереди; заберёт их следующий проход."""
        gen, at = getattr(self, "_drop_gen", 0) + 1, self.__dict__.setdefault("_drop_at", {})
        for name in queues:
            pend = self.__dict__.setdefault(name, {})
            for ip, x in changed.items():
                pend[ip] = {"old": pend.get(ip, x)["old"], "new": x["new"]}
            pend.update({f"up:{uid}": {} for uid in exits})
        at.update(dict.fromkeys([*changed, *(f"up:{uid}" for uid in exits)], gen))
        self._drop_gen = gen                    # последним: проход, который прочитал этот номер, смену уже видит
        self.trigger()

    def drops_ready(self, pend: dict) -> dict:
        """Смены пути из очереди pend, которые этот проход видел (_drop_upto), — забрать их из неё. Сохранённая, пока он шёл, ждёт
        следующего: её правила ещё не стоят, и запись, удалённая сейчас, завелась бы снова прежним путём и висела (решения Ч,
        часть 2: двое клиентов подряд), а посредник получил бы её с прежними политиками."""
        at, upto = getattr(self, "_drop_at", {}), getattr(self, "_drop_upto", None)
        ready = {k: x for k, x in list(pend.items()) if upto is None or at.get(k, 0) <= upto}
        for k, x in ready.items():
            if pend.get(k) is x:
                pend.pop(k, None)
        return ready

    def limit_reached(self, st: dict, rules=(), exits: dict | None = None) -> None:
        """Месячный лимит правил (rules: [(ключ клиента | None, id, quota_action)]) или выходов (exits: {id: куда теперь}) кончился:
        их начатые соединения закрываются, куда бы ни вели новые — в блок, «Напрямую», на другой выход (Ш2.11, владелец
        2026-12-18). Правило по адресам ядро останавливает само, а соединение посредника и решённый по имени QUIC шли бы прежним
        выходом сверх лимита, пока не кончатся. Считается так, будто человек сменил выход сам; у балансировки и резерва выход
        соединения в настройках не виден — его закрывают по самому выходу."""
        new = {**st, **{k: copy.deepcopy(st[k]) for k in ("routing", "clients", "settings") if k in st}}
        own = [r for c in new["clients"].values() for r in c.get("rules") or []]
        for pk, rid, to in rules:
            for r in new["routing"]["rules"] if pk is None else new["clients"][pk].get("rules") or []:
                if r.get("id") == rid:
                    r["outbound"], r["balance"] = to, None
        over = {f"up:{uid}": to for uid, to in (exits or {}).items()}
        spots = [(c, "outbound") for c in new["clients"].values()] + \
            [(r, "outbound") for r in [*new["routing"]["rules"], *own]] + \
            [(rec, "default") for p, rec in protos.routes(new) if not self.balance_on(st, p)]
        for o, f in spots:
            o[f] = over.get(o.get(f), o.get(f))
        self.note_change(st, new, exits or ())

    def _lists_moved(self) -> tuple[dict, dict, set]:
        """Списки сетей правил: (с чем стояли прежние правила, с чем стоят эти; id → сети) и списки доменов, чьё содержимое сменилось
        (Щ4.10: правка списка и его автообновление меняют путь сайтов, хотя настройки правил те же). Первый проход после запуска
        панели — ничего: с чем стояли правила до него, неизвестно."""
        now = getattr(self, "_lists_now", None) or {}
        was, self._lists_was = getattr(self, "_lists_was", None), now
        sums, self._names_sum = getattr(self, "_names_sum", None), getattr(self, "_names_now", None) or {}
        if was is None:
            return now, now, set()
        return was, now, {k for k, v in self._names_sum.items() if (sums or {}).get(k, v) != v}

    def _run_drops(self, t: system.Target, st: dict) -> None:
        """После новых правил nftables: удалить записи conntrack соединений клиентов, чей путь сменился (ctflush.py в
        сети сервера AWG). Соединения посредника правил по доменам закрывает он сам (_sni_drops), а начатые до первого такого правила —
        здесь же ("names", Я1а.04). Только смены, которые этот проход видел (drops_ready). Соединения пользователей SOCKS5 сбрасывает
        ещё и программа входа (_cut_socks). ctflush.py не ответил — то же задание следующим проходом (Я14.13)."""
        left, self._drops_left = getattr(self, "_drops_left", None) or [], []
        for key, job, tries in left:
            if key == t.key:                    # сеть новая — и записей прежней в ней нет
                self._ctflush(t, job, tries + 1)
        pend = self.drops_ready(getattr(self, "_drops", None) or {})
        was, now, names = self._lists_moved()
        moved = {lid for lid in was.keys() & now.keys() if was[lid] is not now[lid] and was[lid] != now[lid]}
        if not pend and not moved and not names:
            return
        over = {k[3:] for k in pend if k.startswith("up:")}
        pend = {ip: x for ip, x in pend.items() if not ip.startswith("up:")}
        if moved or names:                      # путь тот же, а сайты в списке — другие (Щ4.10)
            pend = {**{ip: {"old": p, "new": p} for ip, p in self.paths(st).items()
                       if any(lid in moved for lids, _ in p["rules"] for lid in lids) or
                       any(lid in names for lids, _ in p["drules"] for lid in lids)}, **pend}
        if not pend and not over:
            return
        # прежний путь — по спискам, с которыми стояли прежние правила: их содержимое могло смениться, а удалённого вместе с правилом
        # списка на диске уже нет — и его соединения оставались прежним путём
        lids = {lid for x in pend.values() for p in (x["old"], x["new"]) for lids, _ in p["rules"] for lid in lids}
        before = {lid for lid in lids if was.get(lid, ()) != now.get(lid, ()) and lid in was}
        old = lambda p: [[[f"{lid}@was" if lid in before else lid for lid in lids], out] for lids, out in p["rules"]]  # noqa: E731
        quic = {ip for ip, x in pend.items() if x["old"]["drules"] != x["new"]["drules"] or
                any(lid in names for lids, _ in x["new"]["drules"] for lid in lids)}
        outs = {ip: sorted({out for _, out in x["new"]["drules"]}) for ip, x in pend.items() if x["old"]["drules"] != x["new"]["drules"]}
        users = sorted(c["ip"] for c in getattr(self, "led", None) or [] if c.get("proto") == "socks" and outs.get(c.get("ip")))
        job = {"clients": {ip: {"old": {"rules": old(x["old"]), "default": x["old"]["default"]},
                                "new": {"rules": x["new"]["rules"], "default": x["new"]["default"], **({"names": outs[ip]} if outs.get(ip) else {})}}
                           for ip, x in pend.items()},
               "lists": {**{lid: now[lid] if lid in now else self._cidrs(lid) for lid in sorted(lids)},
                         **{f"{lid}@was": was[lid] for lid in sorted(before)}},
               "skip": list(nftgen.LOCAL_NETS), "quic": sorted(quic), **({"tell": users} if users else {}), **self.behind_job()}
        marks = [nftgen.mark_for(u["num"]) for u in st["upstreams"] if u["id"] in over] if over else []
        if marks:           # лимит выхода: соединения, которые запомнили его сами (балансировка, QUIC по имени сайта)
            job |= {"marks": marks, "who": sorted(c["ip"] for c in self.led if c.get("ip"))}
        if config.DRY_RUN:
            log.info("connections with a new path: %d clients", len(pend))
            return
        gone = self._ctflush(t, job)
        self._cut_sox(t, job, over)             # выходы SOCKS5: их соединения держит программа, без неё они остались бы на прежнем
        self._cut_socks(t, job, gone)

    def _ctflush(self, t: system.Target, job: dict, tries: int = 1) -> list:
        """Задание ctflush.py → [[адрес пользователя SOCKS5, сайт]] удалённых соединений ("tell"). Не ответил (убит — мало памяти, не
        уложился в срок) — задание целиком остаётся следующему проходу: раньше смена терялась, и начатый звонок молчал, пока
        приложение само не переподключится. DROP_TRIES раз — и всё: ядро, которое этого не умеет, не умело и раньше."""
        try:
            p = t.ns([sys.executable, CTFLUSH], input=json.dumps(job), check=False, timeout=60)
            got = json.loads(p.stdout or "")
            log.info("connections with a new path: %s", {k: got.get(k) for k in ("seen", "deleted")})
            return got.get("gone") or []
        except subprocess.TimeoutExpired:
            why = "no answer in 60 s"
        except (ValueError, AttributeError):
            why = (p.stderr or p.stdout or "").strip()[-200:]
        log.warning("connections with a new path: %s", why)
        if tries < DROP_TRIES:
            self._drops_left.append((t.key, job, tries))
        return []

    def _cut_socks(self, t: system.Target, job: dict, more=()) -> None:
        """Открытые соединения пользователей SOCKS5, чей путь сменился, — сбросить в самой программе входа (Ч6.27): приложение,
        которое только читает (загрузка файла), иначе узнало бы об этом через минуты. Какие — решает то же правило
        (ctflush.changed), но по списку программы, а не по удалённым записям conntrack: запись соединения с подменой адреса
        ядро убирает и само, как только первый его пакет уходит через другой интерфейс, — к приходу ctflush.py её уже нет.
        После него, а не до: новое соединение приложения не должно попасть под удаление записей. Программа не ответила — не
        ошибка прохода: соединения кончатся сами, как у клиентов VPN. more — и эти [(IP, сайт)]: их записи удалил ctflush.strayed."""
        from .. import socksbox
        srv = getattr(t, "socks", None)
        users = sorted(c["ip"] for c in getattr(self, "led", None) or []
                       if c.get("proto") == "socks" and c.get("ip") in job["clients"])
        if srv is None or not users:
            return
        try:
            rows = [{"src": a, "dst": d, "proto": socket.IPPROTO_TCP} for a, d in socksbox.sites(srv.hd, users)]
            conns = [[e["src"], e["dst"]] for e in ctflush.changed(job, rows)] if rows else []
            conns += [list(x) for x in more if list(x) not in conns]
            if conns:
                log.info("SOCKS5 connections with a new path: %d cut", socksbox.cut(srv.hd, conns))
        except (OSError, ValueError) as e:
            log.info("SOCKS5 connections with a new path: %s", e)

    # -------------------------------------------------------- ip rule/route
    def _sync_rules(self, t: system.Target, add_only: bool = False) -> None:
        """ip rule и маршруты таблиц выходов — одной командой `ip -batch` (раньше — по два процесса на выход
        каждый проход). Маршруты заново ставятся, когда изменился набор туннелей (новый туннель — новое
        время запуска) или прошло ROUTES_EVERY: исчезнуть сами они могут только вместе с интерфейсом.
        add_only — проход сразу после запуска туннелей, до правил nftables с их метками (метка без своего
        ip rule ушла бы по основной таблице, мимо выхода): только добавить недостающее. Лишнее убирается в
        конце прохода, когда новые правила nftables уже не ставят метку остановленного выхода.
        Выход SOCKS5 (этап 3.1, часть 3б): в его таблице `local default dev lo` — пакет с его меткой остаётся на этом сервере, и
        nftables отдаёт его программе (nftgen.sox_chains). Этот маршрут — только после правил: без них такой пакет достался бы
        любой программе сервера, которая слушает этот порт. И «к подсетям клиентов — основная таблица» раньше правил выходов
        (RULE_PRIO_CLIENTS): иначе обратная проверка адреса клиента (с меткой, src_valid_mark) отбрасывала бы всё подряд. src —
        127.0.0.1: адрес отправителя своих запросов через выход (DNS, проверки); он есть всегда, а адрес сайта здесь не годится."""
        want = {r.num: r for r in self.rt.values()}
        sox = {n for n, r in want.items() if getattr(r, "kind", "awg") == "socks5"}
        nets = self._near_nets(t) if sox else []
        key = (t.key, tuple(sorted((n, r.iface, r.started) for n, r in want.items())), tuple(nets))
        if add_only and getattr(self, "_rules_ok", None) == key:
            return              # туннели те же, что при прошлой сверке: правила и маршруты уже на месте
        lo, hi = config.RULE_PRIO_BASE + 1, config.RULE_PRIO_BASE + config.MAX_UPSTREAMS
        have = self._ip_rules(t)
        present, near = set(), set()
        cmds, adds = [], []
        for rule in have:
            prio = rule.get("priority", 0)
            if (mine := routernet.near_rule(rule)):             # чужое правило с этим приоритетом не трогать (Щ3.04)
                net = f"{rule['dst']}/{rule.get('dstlen', 32)}"
                if net in nets and net not in near:
                    near.add(net)
                elif not add_only and (nets or not sox):        # подсети не прочитались — «не знаю», а не «их нет»
                    cmds.append(f"rule del {mine}")
            if not lo <= prio <= hi:
                continue
            num = prio - config.RULE_PRIO_BASE
            ok = num in want and str(rule.get("table")) == str(config.TABLE_BASE + num) and \
                int(str(rule.get("fwmark", "0")), 0) == nftgen.mark_for(num)
            if ok and num not in present:
                present.add(num)
            elif not add_only or num in want:
                # add_only не трогает правила остановленных выходов: их метку nftables ещё ставит, и без
                # правила (таблица с unreachable) она ушла бы по основной таблице
                cmds.append(f"rule del priority {prio}")
                if num not in want:
                    cmds.append(f"route flush table {config.TABLE_BASE + num}")
        for num in sorted(want):
            if num not in present:
                adds.append((num, ["rule", "add", "fwmark", hex(nftgen.mark_for(num)), "lookup",
                                   str(config.TABLE_BASE + num), "priority", str(config.RULE_PRIO_BASE + num)]))
        cmds += [f"rule add to {n} lookup main priority {config.RULE_PRIO_CLIENTS}" for n in nets if n not in near]
        cmds += [" ".join(a) for _, a in adds]
        now = time.time()
        routes = key != getattr(self, "_routes_key", None) or now - getattr(self, "_routes_at", 0) >= ROUTES_EVERY
        if routes:
            for num in sorted(want):
                table = config.TABLE_BASE + num
                # Если туннель исчезнет, останется unreachable — трафик не утечёт мимо
                cmds.append(f"route replace unreachable default metric 4096 table {table}")
                if num not in sox:
                    cmds.append(f"route replace default dev {want[num].iface} table {table}")
                elif not add_only:
                    cmds.append(f"route replace local default dev lo src 127.0.0.1 table {table}")
        if not cmds:
            self._rules_ok = key
            return
        p = t.ns(["ip", "-force", "-batch", "-"], input="\n".join(cmds) + "\n", check=False)
        self._rules_ok = None
        if p.returncode != 0:
            # Что-то не прошло (интерфейс как раз пропал и т. п.). Маршруты — заново на следующем проходе;
            # недостающее правило — отдельной командой, и её ошибка видна, как раньше. Что именно не прошло — в журнал: на строке,
            # которую ip не разобрал, он бросает и всё, что за ней, и с -force (Щ3.04)
            err = (p.stderr or p.stdout or "").strip()[-300:]
            if err and err != getattr(self, "_rules_err", None):
                log.warning("ip rules and routes of the exits: %s", err)
            self._routes_key, self._rules_err = None, err
            if adds:
                got = {r.get("priority", 0) - config.RULE_PRIO_BASE for r in self._ip_rules(t)}
                for num, a in adds:
                    if num not in got:
                        t.ns(["ip", *a])
            return
        if routes:
            # до правил nftables маршруты выходов SOCKS5 не ставились: их поставит конец прохода
            self._routes_key, self._routes_at = None if add_only and sox else key, now
        self._rules_ok = key

    def _near_nets(self, t: system.Target) -> list[str]:
        """Подсети клиентов и связь с входами: к ним — всегда по основной таблице (_sync_rules). Со связи приходят и сообщения
        входа «пакет велик» о соединениях программы выходов. И частные сети за клиентами: без этого обратная проверка их адреса отбрасывала
        бы всё, что они шлют в выход SOCKS5. Не частные — нет: «к интернету — основная таблица» увело бы и чужие соединения мимо выходов."""
        link = (getattr(t, "link", None) or {}).get("subnet") if getattr(t, "kind", None) == "router" else None
        own = [n for n in [*self.own_nets(t), link] if isinstance(n, str) and n]
        inside = lambda n, nets: any(n.subnet_of(ipaddress.ip_network(x, strict=False)) for x in nets)  # noqa: E731
        lans = [n for n, _, _ in self.behind_rows() if inside(x := ipaddress.ip_network(n), nftgen.LOCAL_NETS) and not inside(x, own)]
        return sorted({*own, *lans})

    @staticmethod
    def _ip_rules(t: system.Target) -> list[dict]:
        p = t.ns(["ip", "-j", "rule", "show"], check=False)
        try:
            return json.loads(p.stdout or "[]")
        except ValueError:
            return []

    def _sysctl(self, t: system.Target) -> None:
        kvs = ["net.ipv4.ip_forward=1", "net.ipv4.conf.all.src_valid_mark=1"]
        if t.kind == "host":
            # На хосте all / default — это проверка обратного пути у всех его интерфейсов (её мог включить
            # администратор): мягкая проверка нужна только интерфейсу сервера и туннелям выходов (им она
            # ставится при запуске). Действует большее из all и своего значения, поэтому своего хватает.
            kvs += [f"net.ipv4.conf.{n}.rp_filter=2" for n in system.client_ifaces(t)]
        else:
            kvs += ["net.ipv4.conf.all.rp_filter=2", "net.ipv4.conf.default.rp_filter=2"]
        for kv in kvs:
            t.ns(["sysctl", "-qw", kv], check=False)

"""Своя балансировка клиента (#93; 1.27.0, этап 3.2, часть 3б; решение владельца 2026-12-20): вместо одного выхода у клиента — несколько,
как в правиле. В его записи (state["clients"]): balance — id выходов, balance_fb — «Если все выходы недоступны», outbound — первый из них
(«up:…», никогда не «как у всех»). Клиента распределяет движок (routes._balance) — по тем же скоростям, что «По умолчанию».

**Для прежнего выпуска** (state.json и копия): 1.26.0 этих полей не знает и ведёт клиента одним выходом — outbound. На диске там не просто
первый, а тот, с которым он не уйдёт мимо (there): включённый, чей собственный резерв — не «Напрямую», если человек его здесь не выбирал.
Обратно (from_disk): выход, который там удалили, уходит из балансировки, выбранный вместо него встаёт на его место; не осталось ни одного —
клиент остаётся на том, что выбрали там. Окно клиента, сохранённое там, пишет запись без этих полей — это выбор человека."""
from __future__ import annotations

from . import revexit, srcaddr

KEYS = ("balance", "balance_fb")


def ids(cp: dict | None) -> list[str] | None:
    """Выходы своей балансировки клиента; None — её нет (или запись не разбирается: тогда выход — outbound, один из её же)."""
    v = (cp or {}).get("balance")
    return v if isinstance(v, list) and v and all(isinstance(x, str) for x in v) else None


def drop(cp: dict) -> dict:
    """Запись без своей балансировки (выбрали один выход или «как у всех»)."""
    return {k: v for k, v in cp.items() if k not in KEYS}


def _ends_direct(ups: dict, u: dict) -> bool:
    """Резерв выхода (по цепочке) — «Напрямую»."""
    seen, v = set(), u.get("fallback") or "direct"
    while isinstance(v, str) and v.startswith("up:") and v not in seen:
        seen.add(v)
        v = (ups.get(v[3:]) or {}).get("fallback") or "direct"
    return srcaddr.is_direct(v)


def there(st: dict, cp: dict) -> str:
    """Выход клиента для прежнего выпуска. Включённых нет — резерв: туда он идёт и здесь."""
    ups, fb = {u["id"]: u for u in st.get("upstreams") or ()}, cp.get("balance_fb") or "block"
    on = [ups[i] for i in cp["balance"] if i in ups and ups[i].get("enabled", True)]
    on.sort(key=lambda u: (not srcaddr.is_direct(fb) and _ends_direct(ups, u), bool(revexit.listen_port(u))))
    return "up:" + on[0]["id"] if on else fb


def to_disk(st: dict) -> dict:
    """Состояние для state.json и копии; своих балансировок нет — то же самое состояние, без копии."""
    cl = st.get("clients") or {}
    out = {pk: to for pk, cp in cl.items() if ids(cp) and (to := there(st, cp)) != cp.get("outbound")}
    return {**st, "clients": {pk: {**cp, "outbound": out[pk]} if pk in out else cp for pk, cp in cl.items()}} if out else st


def marked(st: dict) -> bool:
    """Есть ли в состоянии с диска или из копии свои балансировки (from_disk нужен)."""
    return any(True for _ in _records(st))


def _records(st):
    """Записи клиентов со своей балансировкой; у клиента из устройств (groups.py) — и общая его запись."""
    cl, gs = st.get("clients"), st.get("groups")
    for cp in [*(cl.values() if isinstance(cl, dict) else ()),
               *(r.get("client") for r in (gs.values() if isinstance(gs, dict) else ()) if isinstance(r, dict))]:
        if isinstance(cp, dict) and "balance" in cp:
            yield cp


def from_disk(st: dict) -> dict:
    """Обратно (в том же состоянии)."""
    ups = {u["id"] for u in st.get("upstreams") or () if isinstance(u, dict) and isinstance(u.get("id"), str)}
    for cp in _records(st):
        was = cp["balance"]
        if not isinstance(was, list) or not all(isinstance(x, str) for x in was):
            continue                            # правили руками: ids — «нет её»; в копии поле назовёт проверка
        out, fb = cp.get("outbound"), cp.get("balance_fb")
        new = out[3:] if isinstance(out, str) and out[:3] == "up:" and out[3:] in ups and out[3:] not in was and out != fb else None
        got, used = [], False
        for x in was:
            if x in ups:
                got.append(x)
            elif new and not used:              # удалённый там — на его месте тот, которым его заменили
                got.append(new)
                used = True
        if not got:
            for k in KEYS:
                cp.pop(k, None)
            continue
        cp["balance"], cp["outbound"] = got, "up:" + got[0]
        if not isinstance(fb, str) or fb[:3] == "up:" and fb[3:] not in ups:
            cp["balance_fb"] = "block"          # ссылка в никуда — «Блокировать» (Щ2.01, Щ4.11)
    return st

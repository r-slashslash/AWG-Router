"""Клиент из нескольких устройств (#88; 1.27.0, этап 3.2, часть 3а; решения владельца 2026-12-16 и 2026-12-23).

У клиента с одним устройством всё как было: он — его ключ, и ничего нового в состоянии нет. У клиента из двух устройств и больше —
свой номер «c_…», первое устройство ничем не отличается от остальных. Общее на клиента: выход, правила, заметка, срок, лимит,
скорость, личная ссылка. Своё у устройства: название, протокол, ключ, адрес, конфиг, маскировка, входящий адрес, звонок сервера.

**В памяти** (Store.state): общее записано там же, где у клиента с одним устройством, но под номером клиента, а не под ключом —
clients[c_…], limits[c_…], shares[токен].pk = c_…; чей ключ — devices[ключ] = {"of": "c_…"}, сам клиент — groups[c_…] = {"name",
"created", "off"} (off — клиент отключён целиком: вручную, по сроку или лимиту).
Всё, что спрашивает «политика ключа», «лимит ключа», сначала спрашивает, чей он (of). Имя устройства — в файле имён его сервера:
«Иван · Телефон» (label); в devices — только копия для записей (как имя у clients).

Поля устройства, кроме of: name; off — отключено отдельно («Включить клиента» его не включает); wait — новое, ещё не работает: его
включит проход, когда встанут правила с его адресом (иначе оно до них шло бы по «По умолчанию» протокола, мимо выхода клиента);
base — его трафик до переноса «Из клиентов» (в счёт клиента не идёт).

**На диске и в копии** (to_disk) — как поймёт 1.26.0: каждое устройство — клиент с копией правил, выхода, скорости и полным лимитом,
а всё о клиенте — рядом, в groups[c_…] (незнакомый ключ верхнего уровня 1.26.0 хранит). Номер клиента внутри clients, limits и
shares не пишется никогда: 1.26.0 отказала бы во всей копии. Исчерпавший лимит записан отключённым вручную: по трафику одного
устройства 1.26.0 включила бы его. **Обратно** (from_disk): отпечаток записанного (sum) говорит, чьи настройки там меняли, — такое
устройство уходит отдельным клиентом с ними; поменялось одинаково у всех (удалили выход) — меняется сам клиент."""
from __future__ import annotations

import copy
import hashlib
import json
import re
import time

from . import awgconf, protos
from .traffic import month_key

CID_RE = re.compile(r"c_[0-9a-z]{1,22}\Z")
SEP = " · "
NAME_MAX = 200              # имя из файла сервера бывает длиннее, чем даёт ввести панель (users.NAME_MAX)
DEVICES_MAX = 32            # устройств у одного клиента
DEV_FIELDS = ("name", "off", "wait", "late", "gone", "base")
# отметки устройства: off — отключено отдельно; wait — новое, ждёт правил со своим адресом (add_devices); late — его сервер не принял
# «Отключить» или «Включить» клиента, догоняет проход (Ю1.08); gone — ни на одном сервере его сейчас нет (alive, Ю1.04)


def is_cid(v) -> bool:
    return isinstance(v, str) and bool(CID_RE.match(v))


# ------------------------------------------------------------------ чей ключ
def of(st: dict, pk: str | None) -> str | None:
    """Чей это ключ: номер клиента из нескольких устройств или — у клиента с одним — сам ключ (и у номера — он же)."""
    d = (st.get("devices") or {}).get(pk)
    return d["of"] if d else pk


def rec(st: dict, pk: str | None) -> dict:
    """Запись клиента, чей это ключ (выход, правила, заметка), — только читать; своей нет — пустая."""
    return (st.get("clients") or {}).get(of(st, pk) or "") or {}


def limit(st: dict, pk: str | None) -> dict:
    """Срок, лимит и скорость клиента, чей это ключ, — только читать."""
    return (st.get("limits") or {}).get(of(st, pk) or "") or {}


def members(st: dict, cid: str) -> list[str]:
    """Ключи устройств клиента по порядку; клиент с одним устройством — его ключ."""
    return [pk for pk, d in (st.get("devices") or {}).items() if d["of"] == cid] or ([] if is_cid(cid) else [cid])


def alive(st: dict, pks: list[str]) -> list[str]:
    """Устройства, которые есть на серверах: лишнего (gone — добавление оборвалось или его удалили мимо панели) человек не видит, и места
    оно не занимает. Запись о нём остаётся: ключ вернётся в файл сервера — это снова устройство своего клиента, а не новый клиент «как у
    всех» мимо его «Блокировать» (Ю1.04). Ставит и снимает отметку ServerManager.sync_devices."""
    devs = st.get("devices") or {}
    return [pk for pk in pks if not (devs.get(pk) or {}).get("gone")]


def waits(st: dict, pk: str) -> bool:
    """Новое устройство, которое включит конец прохода: оно не «отключено». Отключили его или всего клиента — отключено."""
    d = (st.get("devices") or {}).get(pk) or {}
    return bool(d.get("wait") and not d.get("off") and not st["groups"][d["of"]].get("off"))


def by_client(st: dict) -> dict[str, list[str]]:
    """{номер клиента: ключи} — только клиенты из устройств: перебирать их members на каждого стоило бы квадрата."""
    out: dict[str, list[str]] = {cid: [] for cid in st.get("groups") or {}}
    for pk, d in (st.get("devices") or {}).items():
        out.setdefault(d["of"], []).append(pk)
    return out


def title(st: dict, cid: str) -> str:
    return ((st.get("groups") or {}).get(cid) or {}).get("name") or ""


def people(st: dict, rows: list[dict]) -> list[dict]:
    """Клиенты — люди, а не ключи (бот; в браузере — people() в core.js). rows — строки движка, по одной на ключ. → [{"id": номер клиента
    или, у клиента с одним устройством, его ключ; "name", "enabled", "group" — устройств несколько; "devs" — строки его устройств по порядку,
    у каждой "device" — название; "ps" — их протоколы}]. Кому ключ принадлежит сейчас, говорит состояние, а не строка: она — от прошлого опроса."""
    devices, by, out, seen = st.get("devices") or {}, by_client(st), [], set()
    row = {c["public_key"]: c for c in rows} if devices else {}
    for c in rows:
        pk = c["public_key"]
        if pk not in devices:
            out.append({"id": pk, "name": c.get("name") or c.get("ip") or pk[:8], "enabled": bool(c.get("enabled")), "group": False, "devs": [c]})
        elif (cid := devices[pk]["of"]) not in seen:
            seen.add(cid)
            pks = alive(st, by[cid])
            out.append({"id": cid, "name": title(st, cid), "enabled": client_on(st, cid, pks), "group": len(pks) > 1, "devs": [
                # новое ждёт правил с его адресом доли секунды (wait) — это не «отключено»
                {**row[k], "device": row[k].get("device") or devices[k].get("name") or "",
                 "enabled": bool(row[k].get("enabled") or waits(st, k))} for k in pks if k in row]})
    for x in out:
        have = {d.get("proto") or "awg" for d in x["devs"]}
        x["ps"] = [p for p in protos.PROTOS if p in have]
    return out


def label(client: str, dev: str) -> str:
    """Имя устройства в файле имён сервера, событиях и у 1.26.0: «Иван · Телефон»; устройство с именем клиента — просто «Иван»."""
    return dev if not client or dev == client else client + SEP + dev


def dev_name(client: str, full: str) -> str:
    """Обратно: «Иван · Телефон» → «Телефон». Имя, которое сменили в прежнем выпуске или в приложении, — целиком."""
    return full[len(client) + len(SEP):] or full if client and full.startswith(client + SEP) else full


# ------------------------------------------------------------------ собрать и разобрать (внутри Store.mutate)
def new_cid(st: dict) -> str:
    from .store import new_id
    while (cid := new_id("c_")) in (st.get("groups") or {}):
        pass
    return cid


def make(st: dict, pk: str, name: str, dev: str | None = None) -> str:
    """Клиент с одним устройством получает номер: всё его — под номером, ключ — первым устройством (dev — его имя, без него — имя
    клиента). → номер."""
    cid, name = new_cid(st), name[:NAME_MAX]
    st.setdefault("groups", {})[cid] = {"name": name, "created": time.time()}
    st.setdefault("devices", {})[pk] = {"of": cid, "name": dev or name}
    rekey(st, pk, cid)
    if cid in st["clients"]:
        st["clients"][cid]["name"] = name
    return cid


def rekey(st: dict, src: str, dst: str) -> None:
    """Правила, лимит и личная ссылка клиента src — теперь под номером или ключом dst."""
    for k in ("clients", "limits"):
        m = st.setdefault(k, {})
        if src in m:
            m[dst] = m.pop(src)
    for s in (st.get("shares") or {}).values():
        if s.get("pk") == src:
            s["pk"] = dst


def drop_shares(st: dict, cid: str) -> None:
    st["shares"] = {k: v for k, v in (st.get("shares") or {}).items() if v.get("pk") != cid}


def add(st: dict, cid: str, pk: str, name: str, **marks) -> None:
    """Ключ становится устройством клиента cid. Своё у ключа (он был клиентом: правила, лимит, личная ссылка) — прочь: правила и
    лимит теперь клиента, а по прежней ссылке открылись бы конфиги всех его устройств."""
    st.setdefault("devices", {})[pk] = {"of": cid, "name": name, **{k: v for k, v in marks.items() if v}}
    st["clients"].pop(pk, None)
    st.setdefault("limits", {}).pop(pk, None)
    drop_shares(st, pk)


def part(st: dict, pk: str) -> dict:
    """Ключ — больше не устройство (удалили, отделили). → что сделать с итогами трафика и именами файлов сервера:
    {"cid", "base": его, "title", "one": ключ единственного оставшегося | None, "one_base", "gone": клиента больше нет}."""
    d = st["devices"].pop(pk)
    cid = d["of"]
    rest, name = members(st, cid), title(st, cid)
    base = (st["devices"].get(rest[0]) or {}).get("base") if len(rest) == 1 else None
    return {"cid": cid, "base": d.get("base"), "title": name, "one_base": base, "gone": not rest, "one": settle(st, cid)}


def detach(st: dict, pk: str, name: str) -> dict:
    """Устройство — отдельным клиентом с копией выхода, правил, срока, лимита и скорости. Отметки месяца у копии не нужны: её
    трафик начинается с нуля (посчитанное остаётся у клиента). Отключённое отдельно или вместе с клиентом вручную — отключено и
    дальше; по сроку или лимиту — отметка едет с ним: своего трафика у него нет, и по лимиту проход его включит, по сроку — нет. → part."""
    cid, d = of(st, pk), st["devices"][pk]
    off = bool(d.get("off") or st["groups"][cid].get("off"))
    if cp := st["clients"].get(cid):
        st["clients"][pk] = {**copy.deepcopy(cp), "name": name}
        for r in st["clients"][pk].get("rules") or []:
            r.pop("quota_hit", None)
            r.pop("quota_warned", None)
    if L := (st.get("limits") or {}).get(cid):
        st["limits"][pk] = {**L, "quota_done": None, "quota_warned": None, "auto_off": None if d.get("off") else L.get("auto_off")}
    left = part(st, pk)
    # ещё ждёт правил или догоняет «Отключить»: до конца прохода — клиент под своим номером, иначе включить (отключить) его было бы
    # некому — отделённое навсегда оставалось отключённым (Ю1.03); ключ ему вернёт settle
    if marks := {k: True for k in ("wait", "late") if d.get(k)}:
        own = make(st, pk, name)
        st["devices"][pk].update(marks)
        if off:
            st["groups"][own]["off"] = True
    return left


def client_on(st: dict, cid: str, pks: list[str] | None = None) -> bool:
    """Включён ли клиент из устройств: не отключён целиком, и отдельно отключены не все. pks — его ключи, когда спрашивают обо всех
    клиентах подряд (by_client): так и у usage, used и view."""
    g = (st.get("groups") or {}).get(cid) or {}
    return not g.get("off") and any(not st["devices"][pk].get("off") for pk in alive(st, members(st, cid) if pks is None else pks))


def settle(st: dict, cid: str) -> str | None:
    """Осталось одно устройство — клиент снова просто его ключ (→ он); ни одного — клиента нет. Два и больше — ничего. Единственное ещё
    ждёт правил (wait) или догоняет «Отключить» (late) — тоже ничего: без записи о нём включить его было бы некому; включит и вернёт ему ключ конец прохода
    (ServerManager.sync_devices)."""
    pks = members(st, cid)
    if len(pks) > 1 or pks and {"wait", "late"} & (st["devices"].get(pks[0]) or {}).keys():
        return None
    st["groups"].pop(cid, None)
    if pks:
        st["devices"].pop(pks[0])
        name = (st["clients"].get(cid) or {}).get("name")
        rekey(st, cid, pks[0])
        if name:
            st["clients"][pks[0]]["name"] = name
    else:
        st["clients"].pop(cid, None)
        st.get("limits", {}).pop(cid, None)
        drop_shares(st, cid)
    for k in ("groups", "devices"):         # последний такой клиент разобран — состояние снова как у всех
        if not st.get(k):
            st.pop(k, None)
    return pks[0] if pks else None


# ------------------------------------------------------------------ трафик
def usage(st: dict, traffic, cid: str, pks: list[str] | None = None) -> tuple[list[int], list[int]]:
    """Трафик клиента: (за этот месяц, всего) — [rx, tx]: устройства вместе, без того, что было до переноса, и с тем, что потратили
    удалённые и отделённые (лежит под номером клиента)."""
    mk = month_key()
    month, total = [0, 0], [0, 0]
    devs = st.get("devices") or {}
    for pk in {cid: None, **dict.fromkeys(members(st, cid) if pks is None else pks)}:
        b = (devs.get(pk) or {}).get("base") or {}
        m0 = b.get("m") if b.get("month") == mk else None
        for i in (0, 1):
            month[i] += max(0, traffic.month(pk, mk)[i] - (m0 or (0, 0))[i])
            total[i] += max(0, traffic.total(pk)[i] - (b.get("total") or (0, 0))[i])
    return month, total


def used(st: dict, traffic, cid: str, period: str, pks: list[str] | None = None) -> int:
    """Сколько клиент потратил для своего лимита (оба направления): за месяц или всего."""
    if not is_cid(cid):
        return traffic.used(cid, period)
    return sum(usage(st, traffic, cid, pks)[0 if period == "month" else 1])


def view(st: dict, traffic, cid: str, history: bool = True, pks: list[str] | None = None) -> dict:
    """Traffic.view клиента: устройства вместе (как usage), разбивка по выходам и история — суммой."""
    pks = members(st, cid) if pks is None else pks
    m, t = usage(st, traffic, cid, pks)
    out = {"month_rx": m[0], "month_tx": m[1], "total_rx": t[0], "total_tx": t[1], "by_out": {}}
    hist: dict[str, list[int]] = {}
    devs = st.get("devices") or {}
    for pk in {cid: None, **dict.fromkeys(pks)}:
        v = traffic.view(pk, history)
        for o, x in v["by_out"].items():
            have = out["by_out"].setdefault(o, [0, 0])
            have[0], have[1] = have[0] + x[0], have[1] + x[1]
        b = (devs.get(pk) or {}).get("base") or {}
        for mk, rx, tx in v.get("history") or ():
            if mk < b.get("month", ""):
                continue
            less = b["m"] if mk == b.get("month") else (0, 0)
            have = hist.setdefault(mk, [0, 0])
            have[0], have[1] = have[0] + max(0, rx - less[0]), have[1] + max(0, tx - less[1])
    if history:
        out["history"] = [[k, *v] for k, v in sorted(hist.items())[-12:]]
    return out


def device_view(st: dict, traffic, pk: str) -> dict:
    """Traffic.view устройства без истории: перенесённое «Из клиентов» — с переноса, как и в счёте клиента (иначе у «Роутера» за месяц
    было бы больше, чем у всего «Ивана»)."""
    v = traffic.view(pk, history=False)
    b = ((st.get("devices") or {}).get(pk) or {}).get("base")
    if b:
        m = b["m"] if b.get("month") == month_key() else (0, 0)
        for k, less in zip(("month_rx", "month_tx", "total_rx", "total_tx"), (*m, *b["total"])):
            v[k] = max(0, v[k] - less)
    return v


def take_place(st: dict, new: str, old: str) -> None:
    """Устройство new — на месте old в списке клиента (сменили протокол: ключ другой, а устройство то же)."""
    out = {}
    for pk, d in st["devices"].items():
        if pk == old:
            out[new] = st["devices"][new]
        if pk != new:
            out[pk] = d
    st["devices"] = out


def rules_used(st: dict, traffic, cid: str) -> dict[str, list[int]]:
    """Трафик клиента по правилам за месяц (Traffic.client_rules): устройства вместе и то, что потратили удалённые."""
    pks = members(st, cid)
    if pks == [cid]:
        return traffic.client_rules(cid)
    out: dict[str, list[int]] = {}
    for pk in (cid, *pks):
        for r, v in traffic.client_rules(pk).items():
            have = out.setdefault(r, [0, 0])
            have[0], have[1] = have[0] + v[0], have[1] + v[1]
    return out


# ------------------------------------------------------------------ прежний выпуск
_RULE_MARKS = ("quota_hit", "quota_warned")     # отметки событий, а не настройки
_LIMIT_FIELDS = ("expires", "quota", "rate_down", "rate_up")


def _sum(cp, L) -> str:
    """Отпечаток настроек клиента: выход, правила, заметка, срок, лимит, скорость — то, что в прежнем выпуске меняет человек."""
    cp, L = cp or {}, L or {}
    own = cp.get("rules_mode") == "custom"
    rules = [{k: v for k, v in r.items() if k not in _RULE_MARKS} for r in cp.get("rules") or []] if own else []
    lim = {k: L[k] for k in _LIMIT_FIELDS if L.get(k)}
    if lim.get("quota"):
        lim["period"] = L.get("period") or "month"
    # своя балансировка (#93): 1.26.0 её не знает и хранит как есть, а выбрали там клиенту один выход — убирает. Без неё в отпечатке
    # выбор ровно того выхода, что записан у балансировки первым, не был виден, и она возвращалась (Ю1.06)
    bal = [[cp["balance"], cp.get("balance_fb") or ""]] if cp.get("balance") else []
    text = json.dumps([cp.get("outbound") or "inherit", own, rules, cp.get("note") or "", lim, *bal], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def to_disk(st: dict) -> dict:
    """Состояние для state.json и копии. Клиентов из устройств нет — то же самое состояние, без копии."""
    gs = st.get("groups")
    if not gs:
        return st if not {"groups", "devices"} & st.keys() else {k: v for k, v in st.items() if k not in ("groups", "devices")}
    out = {k: v for k, v in st.items() if k != "devices"}
    cl, lim, sh = dict(st.get("clients") or {}), dict(st.get("limits") or {}), dict(st.get("shares") or {})
    out.update(clients=cl, limits=lim, shares=sh, groups={})
    devs, by = st.get("devices") or {}, by_client(st)
    toks: dict[str, dict] = {}
    for t, s in sh.items():
        if is_cid(s.get("pk")):
            toks.setdefault(s["pk"], {})[t] = s
    for cid, g in gs.items():
        cp, L, pks = cl.pop(cid, None), lim.pop(cid, None), by.get(cid) or []
        r = out["groups"][cid] = {
            "name": g["name"], "created": g.get("created"), **({"off": True} if g.get("off") else {}), "sum": _sum(cp, L),
            "devs": {pk: {**{k: devs[pk][k] for k in DEV_FIELDS if k in devs[pk]}, "key": pk in (st.get("keys") or {})} for pk in pks}}
        if cp:
            r["client"] = copy.deepcopy(cp)
        if L:
            r["limits"] = copy.deepcopy(L)
        for t, s in toks.get(cid, {}).items():
            r.setdefault("shares", []).append(t)
            if pks:
                sh[t] = {**s, "pk": pks[0]}     # там у ссылки — одно устройство
            else:
                sh.pop(t)
        for pk in pks:
            if cp:
                cl[pk] = {**copy.deepcopy(cp), "name": label(g["name"], devs[pk].get("name") or g["name"])}
            if L:
                lim[pk] = copy.deepcopy(L)
                if str(L.get("auto_off") or "").startswith("quota:"):
                    lim[pk]["auto_off"] = None
    return out


def marked(st: dict) -> bool:
    """Есть ли в состоянии с диска или из копии клиенты из устройств (from_disk нужен)."""
    return isinstance(st, dict) and "groups" in st


class Bad(ValueError):
    """Запись groups не того вида: поле — для ошибки в копии."""

    def __init__(self, field: str):
        super().__init__(field)
        self.field = field


def _pair(v) -> bool:
    return isinstance(v, list) and len(v) == 2 and all(isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in v)


def check(gs) -> None:
    """Вид записи groups на диске и в копии (одна проверка на оба пути); сами правила, лимит и ссылки проверяет тот, кто и у
    клиентов с одним устройством (api/backup). Не так — Bad с именем поля."""
    if not isinstance(gs, dict):
        raise Bad("groups")
    seen: set[str] = set()
    for cid, r in gs.items():
        f = f"groups.{str(cid)[:12]}"
        if not is_cid(cid) or not isinstance(r, dict):
            raise Bad(f)
        name = r.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > NAME_MAX:
            raise Bad(f + ".name")
        if not isinstance(r.get("sum"), str) or not isinstance(r.get("off", False), bool) or \
                not isinstance(r.get("client", {}), dict) or not isinstance(r.get("limits", {}), dict):
            raise Bad(f)
        if not isinstance(r.get("shares", []), list) or not all(isinstance(t, str) for t in r.get("shares", [])):
            raise Bad(f + ".shares")
        ds = r.get("devs")
        # с запасом: сверх предела — записи устройств, которых на серверах нет (gone), и те, кого копия не знала (backup.keep_newer)
        if not isinstance(ds, dict) or len(ds) > 8 * DEVICES_MAX:
            raise Bad(f + ".devs")
        for pk, d in ds.items():
            if not awgconf.KEY_RE.match(pk) or pk in seen or not isinstance(d, dict):
                raise Bad(f"{f}.devs")
            seen.add(pk)
            if any(not isinstance(d.get(k, False), bool) for k in ("off", "wait", "late", "gone", "key")) or not isinstance(d.get("name", ""), str) or \
                    len(d.get("name", "")) > NAME_MAX:
                raise Bad(f"{f}.devs")
            b = d.get("base")
            if b is not None and not (isinstance(b, dict) and _pair(b.get("total")) and _pair(b.get("m")) and isinstance(b.get("month"), str)):
                raise Bad(f"{f}.devs.base")


def from_disk(st: dict) -> dict:
    """Обратно (в том же состоянии). Запись, которая не разбирается (state.json правили руками), — без клиента из устройств: каждое
    остаётся отдельным клиентом со своей копией правил и выхода, мимо них никто не идёт."""
    gs = st.pop("groups", None)
    st.pop("devices", None)
    for cid, r in (gs if isinstance(gs, dict) else {}).items():
        try:
            check({cid: r})
        except Bad:
            continue
        if not set(r["devs"]) & set(st.get("devices") or {}):
            _back(st, cid, r)
    return st


def _back(st: dict, cid: str, r: dict) -> None:
    cl, lim, sh = (st.setdefault(k, {}) for k in ("clients", "limits", "shares"))
    cp, L = r.get("client"), r.get("limits")
    # удалённое там: ключа больше нет (у пользователя SOCKS5 его и не было — там его не видно и удалить нечем)
    pks = [pk for pk, d in r["devs"].items() if not d.get("key") or pk in (st.get("keys") or {})]
    now = {pk: _sum(cl.get(pk), lim.get(pk)) for pk in pks}
    away = [pk for pk in pks if now[pk] != r["sum"]]
    if away and len(away) == len(pks) and len(set(now.values())) == 1:
        # у всех одно и то же: выход удалили и заменили, или так поправили каждое, — это изменение самого клиента
        cp, got = cl.get(pks[0]), lim.get(pks[0])
        same = got and L and all(got.get(k) == L.get(k) for k in ("expires", "quota", "period"))
        L, away = {**got, "auto_off": L.get("auto_off")} if same else got, []
    stay = [pk for pk in pks if pk not in away]
    if not stay:
        return                      # всё разобрали или удалили там: каждое — само по себе, ссылка — как там
    st.setdefault("groups", {})[cid] = {"name": r["name"], "created": r.get("created"), **({"off": True} if r.get("off") else {})}
    for pk in stay:
        st.setdefault("devices", {})[pk] = {"of": cid, **{k: r["devs"][pk][k] for k in DEV_FIELDS if r["devs"][pk].get(k)}}
        cl.pop(pk, None)
        lim.pop(pk, None)
    if cp:
        cl[cid] = {**cp, "name": r["name"]}
    if L:
        lim[cid] = L
    # ссылка клиента — прежняя, если её там не сменили; выданные там на одно устройство — прочь: по ним открылись бы все
    keep = set(r.get("shares") or ())
    for t in [t for t, s in sh.items() if isinstance(s, dict) and s.get("pk") in stay]:
        if t in keep:
            sh[t]["pk"] = cid
        else:
            sh.pop(t)

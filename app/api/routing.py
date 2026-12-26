"""Общие правила маршрутизации, списки сетей и доменов и «Проверка маршрута»."""
from __future__ import annotations

import ipaddress
import re
import socket

from .. import (awgconf, checks, countries, domains, groups, lists, protos, srcaddr)
from ..checks import bad, field
from ..i18n import Msg, MsgError
from ..panel import (app, engine, store)
from ..store import TEXT_KINDS, Store, new_id
from ..users import UserError

# ------------------------------------------------------------------ routing
def rule_lists(rules) -> set[str]:
    return {lid for r in rules or [] if isinstance(r, dict) for lid in r.get("lists") or []}


def drop_unused_lists(st: dict, ids) -> list[str]:
    """Списки, которые убрали из правил (удалили правило или список из него) и которые больше не стоят ни в одном
    правиле, удаляются вместе с ними (1.23.0, решение владельца 2026-11-19: раздела «Списки» больше нет). Свои сайты
    выхода — тоже, и выход их забывает. → удалённые (после записи — lists.delete_cidrs)."""
    gone = [lid for lid in sorted(set(ids)) if Store.lst(st, lid) and not Store.list_refs(st, lid)]
    if gone:
        st["lists"] = [l for l in st["lists"] if l["id"] not in gone]
        for u in st["upstreams"]:
            if u.get("own_list") in gone:
                u.pop("own_list", None)
    return gone


def forget_lists(gone: list[str]) -> None:
    for lid in gone:
        lists.delete_cidrs(lid)


def mutate_paths(fn):
    """store.mutate для ручных правок выхода или адреса (правила, «По умолчанию», клиент): соединения, чей путь от этого
    стал другим, оборвутся, когда встанут новые правила (Engine.note_change, 1.25.0). → (результат fn, есть ли такие —
    тогда браузер скажет «Открытые соединения оборвутся»)."""
    old = store.snapshot()
    res = store.mutate(fn)
    return res, engine.note_change(old, store.snapshot())


def reconnect(changed: bool) -> dict:
    return {"reconnect": True} if changed else {}


@app.put("/api/routing")
def put_routing(req):
    body = req.json()

    def fn(st):
        before = rule_lists(st["routing"]["rules"])
        old_rules = st["routing"]["rules"]
        was = _defaults(st)
        bal = checks.balance(st, body["balance"]) if "balance" in body else st["routing"].get("balance")
        strict = checks.strict(body["strict"] if "strict" in body else st["routing"].get("strict"))
        st["routing"] = {"default": checks.outbound(st, body.get("default")),
                         "rules": checks.rules(st, body.get("rules", []), engine.dns_listen(), engine.dns_names_check)}
        keep_quota_marks(old_rules, st["routing"]["rules"])
        if bal:
            st["routing"]["balance"] = bal
        if strict:
            st["routing"]["strict"] = True
        put_routes(st, body.get("protos"))
        # «Напрямую» с основного адреса — «direct»: основной у тех, кто этой записи следует (кто именно — видно только теперь)
        st["routing"]["default"] = srcaddr.fold(st, st["routing"]["default"], protos.followers(st))
        _keep_fb(st, was)
        return drop_unused_lists(st, before - rule_lists(st["routing"]["rules"]))
    gone, changed = mutate_paths(fn)
    forget_lists(gone)
    engine.trigger()
    return {"ok": True, **reconnect(changed)}


def put_routes(st: dict, v) -> None:
    """«По умолчанию» остальных протоколов (этап 3.1, Р16) из запроса: {протокол: {"default", "balance"?} | null — снова туда же,
    куда AmneziaWG}. Протокол не назван — как есть. Ошибка — у поля default_<протокол>."""
    if v is None:
        return
    if not isinstance(v, dict) or any(p not in protos.PROTOS or p == "awg" for p in v):
        bad("err.bad_value")
    for p, r in v.items():
        if r is None:
            protos.drop_route(st, p)
            continue
        with field(f"default_{p}"):
            rec = checks.route(st, r, p)
        protos.set_route(st, p, rec["default"], rec.get("balance"))


def _defaults(st: dict) -> dict[str, dict]:
    """«По умолчанию» каждого протокола, каким оно действует сейчас (копия: дальше записи меняются)."""
    return {p: {"default": r["default"], "balance": dict(r.get("balance") or {})} for p in protos.PROTOS for r in [protos.route(st, p)]}


def _keep_fb(st: dict, was: dict[str, dict]) -> None:
    """После правки «По умолчанию»: у выключенной балансировки каждой записи — её прежний резерв (protos.keep_fb)."""
    for p, rec in protos.routes(st):
        protos.keep_fb(was[p], rec)


def switched_on(st: dict) -> list[str]:
    """Включённые протоколы — чьи строки «По умолчанию» видит человек (вкладка — shownProtos, бот); выключены все — AmneziaWG."""
    return [p for p in protos.PROTOS if protos.is_on(st, p)] or ["awg"]


def can_balance_back(st: dict, p: str) -> bool:
    """Балансировка протокола выключена, а какой была — записано: резерв (balance.fb) и хоть один её выход ещё есть."""
    b = protos.route(st, p).get("balance") or {}
    return not b.get("on") and "fb" in b and any(u["id"] not in (b.get("skip") or []) for u in st["upstreams"])


def balance_back(st: dict, p: str) -> None:
    """Включить балансировку протокола, какой она была: те же выходы и то же «Если все выходы недоступны» (бот, «Вернуть
    балансировку»). Остальные включённые остаются, где были, — и тот, кто шёл туда же, куда AmneziaWG."""
    shown = switched_on(st)
    if p not in shown or not can_balance_back(st, p):
        bad("err.bad_value")
    b = protos.route(st, p)["balance"]
    back = checks.balance(st, b)
    _put_defaults(st, {p: (back["fb"], {"on": True, "skip": back["skip"]})}, shown)


def set_defaults(st: dict, out: str, on: list[str], shown) -> None:
    """«По умолчанию» — выход out у протоколов on из показанных shown (окно выхода, бот); у показанного, но снятого, чьё «По
    умолчанию» — этот выход, — «Напрямую». Запись AmneziaWG — и у тех, кто ей следует: показанный и не отмеченный получает свою
    с прежним выходом, иначе сменился бы вместе с ней. Показан один (или ни одного) и своей записи у него нет — меняется запись
    AmneziaWG: и у выключенных, которых отдельно не настраивали. Балансировка у отмеченного выключается (её выходы остаются)."""
    was = _defaults(st)
    if len(shown) < 2 and (not shown or protos.own_route(st, shown[0]) is None):
        shown, on = ["awg"], ["awg"] if on else []
    want = {}
    for p in shown:
        r = protos.route(st, p)
        if p in on:
            b = r.get("balance")
            want[p] = (out, {**b, "on": False} if b else None)
        elif r["default"] == out and not (r.get("balance") or {}).get("on"):
            want[p] = ("direct", r.get("balance"))
    _put_defaults(st, want, shown)
    _keep_fb(st, was)


def _put_defaults(st: dict, want: dict[str, tuple], shown) -> None:
    """Записать «По умолчанию» {протокол: (выход, балансировка)}: показанный, кто шёл за AmneziaWG и остаётся при прежнем, получает
    свою запись; показан один и своей записи у него нет — меняется запись AmneziaWG."""
    if len(shown) < 2 and want and (p := next(iter(want))) != "awg" and protos.own_route(st, p) is None:
        want, shown = {"awg": want[p]}, ["awg"]     # и у этого протокола — она же: своей записи с прежним выходом ему не заводить (Ю3.01)
    if "awg" in want:
        for p in protos.followers(st):
            if p != "awg" and p in shown and want.get(p) != want["awg"]:
                r = protos.route(st, p)
                protos.set_route(st, p, *want.get(p, (r["default"], r.get("balance") and dict(r["balance"]))))
    for p, (d, b) in want.items():
        if p == "awg" or protos.own_route(st, p) is not None or want.get("awg") != (d, b):
            protos.set_route(st, p, d, b)


def keep_quota_marks(old_rules, rules: list[dict]) -> None:
    """Отметки месячного лимита правила («исчерпан», «предупредили о 90%» в этом месяце) остаются, только пока лимит и
    действие те же. Подняли лимит после исчерпания или правило новое (копия общего в свои правила клиента) — отметки
    снимаются, как у выходов (api/exits.py): иначе строка правила до конца месяца писала бы «лимит исчерпан», а о новом
    пределе не пришло бы ни события, ни сообщения."""
    old = {r.get("id"): r for r in old_rules or () if isinstance(r, dict)}
    for r in rules:
        o = old.get(r.get("id"))
        if o is None or o.get("quota") != r.get("quota") or \
                (o.get("quota_action") or "notify") != (r.get("quota_action") or "notify"):
            r.pop("quota_hit", None)
            r.pop("quota_warned", None)


@app.post("/api/trace")
def trace(req):
    body = req.json()
    return trace_target(body.get("client") or None, str(body.get("ip", "")).strip())


def any_of(client: str) -> bool:
    """«@wg» — «Любой клиент WireGuard» в «Проверке маршрута» (этап 3.1, Р17)."""
    return client[:1] == "@" and client[1:] in protos.PROTOS


def trace_target(client: str | None, ip: str) -> dict:
    """Куда пойдёт трафик до IP или домена (из панели и из Telegram). client — ключ клиента, «@wg» — любой клиент протокола,
    None — любой клиент AmneziaWG."""
    if ":" in ip:
        try:
            ipaddress.IPv6Address(ip.strip("[]").split("/", 1)[0])
        except ValueError:
            bad("err.ip_or_domain")
        bad("tr.ipv6")           # в туннеле только IPv4: такой трафик отбрасывается
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}\Z", ip):
        via = None
        try:
            # как разберёт имя DNS клиента — через его выход (resolve_name), а не DNS провайдера хоста
            if not checks.HOSTNAME_RE.fullmatch(ip.lower().rstrip(".")):
                raise ValueError(ip)            # не имя в интернете (localhost и т. п.) — как раньше
            resolved, via = engine.resolve_name(client if client and (awgconf.KEY_RE.match(client) or any_of(client)) else None, ip)
        except Exception:  # noqa: BLE001  — выхода нет, блок, демо: резолвер панели, как раньше
            try:
                infos = socket.getaddrinfo(ip, None, socket.AF_INET)
                resolved = infos[0][4][0]
            except Exception:  # noqa: BLE001
                try:
                    socket.getaddrinfo(ip, None, socket.AF_INET6)
                except Exception:  # noqa: BLE001
                    # вписан домен, но адрес не нашёлся (опечатка, DNS не ответил) — так и сказать: «укажите домен»
                    # уводил искать причину не там (Л7.08); не похоже на домен — прежний текст
                    if checks.HOSTNAME_RE.fullmatch(ip.lower().rstrip(".")):
                        bad(Msg("err.name_unresolved", host=ip))
                    bad("err.ip_or_domain")
                bad(Msg("tr.ipv6_only", host=ip))   # у домена только AAAA
        res = engine.trace(client, resolved, ip.lower().rstrip("."))
        if via is None:
            res["steps"].insert(0, Msg("tr.resolved", host=ip, ip=resolved))
        else:
            name = Msg("out.direct") if via == "direct" else \
                (Store.upstream(store.snapshot(), via[3:]) or {}).get("name", via)
            res["steps"].insert(0, Msg("tr.resolved_via", host=ip, ip=resolved, via=name))
        res["ip"] = resolved
        return res
    try:
        res = engine.trace(client, ip)
    except ValueError:
        bad("err.ip_or_domain")
    res["ip"] = ip
    return res


# -------------------------------------------------------------------- lists
def list_view(l: dict | None) -> dict | None:
    """Список для браузера. Текст ручного списка (до 2 МБ) не отдаём в /api/state,
    который опрашивается каждые 5 секунд, — только по /api/lists/<id>. busy — скачивается сейчас."""
    if l is None:
        return None
    v = {**l, "busy": l["id"] in engine.lists_busy}
    v.pop("text", None)                  # метка файла с текстом (Store.list_text) браузеру ни к чему
    if l.get("kind") in TEXT_KINDS:
        v["source"] = None
    return v


def _needs_net(l: dict) -> bool:
    """Списку нужна сеть: страны, ASN, по ссылке и домены со ссылками. Ручной список и домены без ссылок
    разбираются за доли секунды — их по-прежнему готовим сразу, и ответ уже с числом записей."""
    if l["kind"] in ("country", "asn", "url"):
        return True
    return l["kind"] == "domains" and bool(domains.split_source(l.get("source") or store.list_text(l["id"]))[0])


def _sites(lid: str) -> tuple:
    """Собранный список: что в нём сейчас."""
    return lists.load_cidrs(lid), domains.load(lid)


def refresh_now_or_bg(lid: str) -> dict | None:
    l = Store.lst(store.snapshot(), lid)
    if l and _needs_net(l):
        engine.refresh_lists_bg([lid])
    else:
        engine.refresh_lists(False, [lid])
    return list_view(Store.lst(store.snapshot(), lid))


@app.get("/api/rule-top/{rid}")
def rule_top(req, rid):
    """Клиенты, больше всех потратившие по правилу за этот месяц (окно правила, 1.24.0): клиент из устройств — одной строкой."""
    st = store.snapshot()
    # только клиенты с общими правилами: свои правила клиента — копия общих с теми же id
    names = {who: groups.title(st, who) or c.get("name") or c.get("ip") or "" for c in engine.clients
             if groups.rec(st, who := groups.of(st, c["public_key"])).get("rules_mode") != "custom"}
    top = engine.traffic.rule_top(rid, of=lambda pk: who if (who := groups.of(st, pk)) in names else None)
    return {"top": [{"pk": who, "name": names[who], "rx": v[0], "tx": v[1]} for who, v in top]}


@app.get("/api/lists/{lid}")
def get_list(req, lid):
    l = Store.lst(store.snapshot(), lid)
    if not l:
        bad("err.not_found", 404)
    out = {k: v for k, v in l.items() if k != "text"}
    if l["kind"] in TEXT_KINDS:
        out["source"] = store.list_text(lid)      # текст ручного списка — из его файла
    return out


@app.post("/api/lists")
def add_list(req):
    body = req.json()

    def fn(st):
        d = checks.list_fields(body)
        lid = d["source"] if d["kind"] == "country" else new_id("l")
        if d["kind"] == "country" and Store.lst(st, lid):
            bad("err.country_exists")
        st["lists"].append({"id": lid, **d})
        return lid
    lid = store.mutate(fn)
    return {"id": lid, **(refresh_now_or_bg(lid) or {})}


# что остаётся у правила страны при повторном нажатии: вписанное человеком — имя, месячный лимит с отметками, ограничение скорости
KEEP_ON_APPLY = ("id", "comment", "quota", "quota_action", "quota_hit", "quota_warned", "rate_down", "rate_up")


def _country_rules(st: dict, cc: str, name: str, texts: dict[str, str]) -> list[str]:
    """Готовые правила в общих (внутри Store.mutate): страны cc или («ip») сайтов проверки IP. texts — тексты списков доменов. → новые
    списки (их скачать). Зоны и адреса страны — «Напрямую», в конец: они широкие и точных правил человека перебивать не должны. «Сайты
    проверки IP» — «Блокировать», первым: 2ip.ru — это и «.ru»; стоят, где их поставил человек."""
    r, made = st["routing"], []

    def sites(lid):
        l = Store.lst(st, lid) or {}
        return domains.split_source(texts.get(lid, "")) if l.get("kind") == "domains" else None
    want = countries.zones(cc) if cc != "ip" else []

    def is_check(lid):
        return bool((s := sites(lid)) and any(map(countries.is_ipcheck, s[0])))

    def has_zones(lid):                 # и с дописанными сайтами: правило уже делает то же
        return bool((s := sites(lid)) and set(want) <= set(domains.parse(s[1])))

    def only_zones(lid):
        return bool((s := sites(lid)) and not s[0] and domains.parse(s[1]) == want)

    def new(fields: dict, lid: str | None = None) -> str:
        lid = lid or new_id("l")
        st["lists"].append({"id": lid, **checks.list_fields(fields)})
        made.append(lid)
        return lid

    def ours(x: dict, out: str, has, only) -> bool:
        """Правило уже делает это (ведёт туда же и список среди его списков) или у него один этот список — так его делала кнопка и
        до 1.27.0. Правило «только для клиентов …» с другим выходом — решение человека."""
        if x["outbound"] == out and not x.get("balance") and any(map(has, x["lists"])):
            return True
        return len(x["lists"]) == 1 and only(x["lists"][0]) and not x.get("protos")

    def wide(x: dict) -> bool:
        """Правило страны — любой из трёх."""
        return x["outbound"] == "direct" and len(x["lists"]) == 1 and (x["lists"][0] in countries.PRESETS or any(
            (s := sites(x["lists"][0])) and not s[0] and domains.parse(s[1]) == countries.zones(c) for c in countries.PRESETS))

    def rule(out: str, has, only, make, extra: dict, end: bool) -> None:
        mine = [x for x in r["rules"] if ours(x, out, has, only)]
        old = mine[0] if mine else None
        ls = old["lists"] if old else [next((l["id"] for l in st["lists"] if only(l["id"])), None) or make()]
        got = {"comment": "", **{k: old[k] for k in KEEP_ON_APPLY if old and k in old}, "lists": ls, "outbound": out, "enabled": True, **extra}
        # ещё одно с тем же единственным списком — прочь: стоя выше, оно перехватывало бы сайты страны
        rest = [x for x in r["rules"] if x is not old and not (x in mine and len(x["lists"]) == 1)]
        # правило страны — в конец, но не мимо таких же: после него только правила стран — стоит где стояло
        if old and (not end or len(ls) > 1 or all(map(wide, r["rules"][r["rules"].index(old):]))):
            rest.insert(sum(1 for x in r["rules"][:r["rules"].index(old)] if x in rest), got)
        else:
            rest.insert(len(rest) if end else 0, got)
        r["rules"] = rest
    if cc == "ip":
        rule("block", is_check, is_check, lambda: new({"kind": "domains", "source": countries.IPCHECK_URL, "name": name}), {}, False)
    else:
        p = countries.PRESETS[cc]
        rule("direct", has_zones, only_zones, lambda: new({"kind": "domains", "source": countries.zones_text(cc),
                                                           "name": " ".join(p["zones"])}), {"dns": list(p["dns"])}, True)
        rule("direct", lambda x: x == cc, lambda x: x == cc, lambda: new({"kind": "country", "source": cc}, cc), {}, True)
    r["rules"] = checks.rules(st, r["rules"])
    return made


@app.post("/api/country-preset")
def country_preset(req):
    """«Готовые правила»: {"cc": страна или «ip» — «Блокировать сайты проверки IP», "name" — имя списка «Сайты проверки IP» на языке панели, "confirm"}. Повторное
    нажатие копий не делает. Своему DNS страны нужен «DNS на сервере» — выключенный включается, и раньше правил: не вышло — не
    меняется ничего. confirm: false — серверы DNS молчат по DoH: сперва спросить, как на «Сервере» (_dns_enc_ask)."""
    body = req.json()
    cc = body.get("cc")
    if cc != "ip" and not countries.preset(cc):
        bad("err.bad_value")
    name = checks.name(body.get("name") or "IP checkers")
    st0 = store.snapshot()
    texts = {l["id"]: store.list_text(l["id"]) for l in st0["lists"] if l["kind"] == "domains"}
    _country_rules(store.snapshot(), cc, name, texts)            # не поместятся — отказ до первой записи
    dns_on = cc != "ip" and not st0["settings"].get("panel_dns")
    if dns_on:
        try:
            res = engine.srv.update_server({"panel_dns": True, **({"confirm": False} if body.get("confirm") is False else {})},
                                           ask_only=body.get("confirm") is False)
            if res.get("confirm"):
                return {"confirm": res["confirm"]}
            if body.get("confirm") is False:
                engine.srv.update_server({"panel_dns": True})
        except (UserError, MsgError) as e:
            bad(e.msg)
    made, changed = mutate_paths(lambda st: _country_rules(st, cc, name, texts))
    for lid in made:
        refresh_now_or_bg(lid)
    engine.trigger()
    return {"ok": True, "dns_on": dns_on, **reconnect(changed)}


@app.put("/api/lists/{lid}")
def edit_list(req, lid):
    body = req.json()

    def fn(st):
        l = Store.lst(st, lid)
        if not l:
            bad("err.not_found", 404)
        if body.get("kind", l["kind"]) != l["kind"]:
            # вид списка не меняется: от него зависят правила (домены не смешиваются с сетями),
            # а у стран id = код страны
            bad("err.list_kind_change")
        # без нового текста в запросе (только название) проверяется прежний текст — из его файла
        d = checks.list_fields(body, {**l, "source": store.list_text(lid)} if l["kind"] in TEXT_KINDS else l)
        if l["kind"] == "country":
            d["source"] = l["source"]  # страну у существующего списка не меняем
        l.update(d)
    store.mutate(fn)
    was = _sites(lid)
    out = refresh_now_or_bg(lid)
    # сайты в списке правила сменились: открытые соединения к ним оборвёт проход (Engine._run_drops, Щ4.10)
    return {**(out or {}), **reconnect(bool(Store.list_refs(store.snapshot(), lid)) and was != _sites(lid))}


@app.delete("/api/lists/{lid}")
def del_list(req, lid):
    def fn(st):
        if not Store.lst(st, lid):
            bad("err.not_found", 404)
        refs = Store.list_refs(st, lid)
        if refs:
            bad(Msg("err.list_in_use", refs=refs[:6]))
        st["lists"] = [l for l in st["lists"] if l["id"] != lid]
    store.mutate(fn)
    lists.delete_cidrs(lid)
    engine.trigger()
    return {"ok": True}


@app.post("/api/lists/{lid}/refresh")
def refresh_list(req, lid):
    if not Store.lst(store.snapshot(), lid):
        bad("err.not_found", 404)
    return refresh_now_or_bg(lid)


@app.get("/api/lists/{lid}/cidrs")
def list_cidrs(req, lid):
    c = lists.load_cidrs(lid)
    return {"count": len(c), "sample": c[:300]}

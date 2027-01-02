"""Выходы: добавить, изменить, удалить, проверить. Окно выхода меняет и общие правила
(apply_exit_routing)."""
from __future__ import annotations

import time

from .. import (awgconf, checks, domains, inaddr, lists, protos)
from ..checks import bad, field
from ..engine import Engine
from ..i18n import Msg
from ..panel import (app, engine, store)
from ..store import Store, new_id
from . import routing

# ---------------------------------------------------------------- upstreams
def apply_exit_routing(st: dict, uid: str, r: dict, name: str) -> tuple[str | None, str | None]:
    """Маршрутизация через выход из его окна: общие правила «списки доменов → выход»
    и «списки сетей → выход» заменяются выбранными; свои домены выхода — его собственный
    список доменов (u["own_list"]); «основной выход». → (список, который нужно обновить;
    список, который нужно удалить). Чего в запросе нет, остаётся как есть (Я4а.01): окно шлёт только тронутые галочки — lists {список:
    нажата ли}, default {протокол: нажат ли}; списки целиком (domain_lists, net_lists, default списком) — как прежде."""
    out = "up:" + uid
    u = Store.upstream(st, uid)
    if not isinstance(r, dict) or not u:
        bad("err.bad_rules")
    own = u.get("own_list") if Store.lst(st, u.get("own_list") or "") else None
    ticks = r.get("lists")
    if ticks is not None and not (isinstance(ticks, dict) and all(isinstance(on, bool) for on in ticks.values())):
        bad("err.bad_rules")
    now = [lid for x in st["routing"]["rules"] if _own_rule(x, out) for lid in x["lists"]]
    now = [x for x in now if (ticks or {}).get(x, True)] + [x for x, on in (ticks or {}).items() if on]
    pick = lambda key, dom: list(dict.fromkeys(
        lid for lid in ((r[key] or []) if key in r else now) if isinstance(lid, str) and Store.lst(st, lid)
        and (Store.lst(st, lid)["kind"] == "domains") == dom))
    dl, nl = pick("domain_lists", True), pick("net_lists", False)
    text = str(r.get("domains") or "").strip()
    refresh = drop = None
    if "domains" not in r:              # свои сайты не трогали — их список там, где стоит
        dl = [own] * (own in now) + [x for x in dl if x != own]
    elif text:
        text = checks.list_fields({"kind": "domains", "source": text, "name": name})["source"]
        if own:
            l = Store.lst(st, own)
            if store.list_text(own) != text or l.get("name") != name:
                l.update(source=text, name=name)
                refresh = own
        else:
            own = new_id("l")
            st["lists"].append({"id": own, "kind": "domains", "source": text, "name": name})
            u["own_list"] = own
            refresh = own
        dl = [own] + [x for x in dl if x != own]
    elif own:
        dl = [x for x in dl if x != own]
        drop = own
    st["routing"]["rules"] = checks.rules(st, merge_exit_rules(st, out, dl, nl, name))
    d = r.get("default")
    if isinstance(d, dict):             # только тронутые кнопки: выход «По умолчанию» другого протокола могли сменить с телефона
        if any(p not in protos.PROTOS or not isinstance(on, bool) for p, on in d.items()):
            bad("err.bad_rules")
        d = [p for p in protos.PROTOS if protos.is_on(st, p) and d.get(p, _is_default(st, p, out))]
    if isinstance(d, list):             # «По умолчанию для клиентов» (этап 3.1): отмеченные протоколы из включённых
        if any(p not in protos.PROTOS for p in d):
            bad("err.bad_rules")
        routing.set_defaults(st, out, d, [p for p in protos.PROTOS if protos.is_on(st, p)])
    # галочка (включён один протокол; страница, открытая до обновления) — у всех включённых, тем же смыслом: при балансировке нажатая
    # её выключает, а не подменяет молча её резерв (Щ4.03). Своя запись выключенного остаётся: на экране её нет, и снятая галочка
    # молча увела бы его клиентов «Напрямую»
    elif isinstance(d, bool):
        shown = [p for p in protos.PROTOS if protos.is_on(st, p)]
        routing.set_defaults(st, out, (shown or ["awg"]) if d else [], shown)
    if drop and not Store.list_refs(st, drop):
        st["lists"] = [x for x in st["lists"] if x["id"] != drop]
        u.pop("own_list", None)
    else:
        drop = None
    return refresh, drop


def _is_default(st: dict, p: str, out: str) -> bool:
    """«По умолчанию» протокола p — этот выход (а не резерв его балансировки): так нажата кнопка в окне."""
    x = protos.route(st, p)
    return x["default"] == out and not (x.get("balance") or {}).get("on")


def _own_rule(x: dict, out: str) -> bool:
    """Включённое общее правило целиком на этот выход (не балансировка) — его списки отмечены в окне выхода."""
    return x["outbound"] == out and not x.get("balance") and x.get("enabled", True)


def merge_exit_rules(st: dict, out: str, dl: list[str], nl: list[str], name: str) -> list[dict]:
    """Общие правила после окна выхода: окно показывает списки ВКЛЮЧЁННЫХ правил на этот выход,
    поэтому меняются только они и только точечно. Снятый список убирается из правила (пустое
    правило — целиком), новый дописывается в первое включённое правило того же вида на этот выход,
    а если такого нет — в новое правило сразу после последнего правила на выход (иначе в начало).
    Выключенные правила, подписи, порядок и правила на другие выходы не меняются.
    Правило с балансировкой — не правило этого выхода, даже если выход в нём первый (его `outbound` —
    первый выход для панелей до 1.24.0): окно выхода его не трогает, оно меняется в своём окне (Л7.17 — снятая
    галочка удаляла всё правило, и его сайты шли по «По умолчанию», с «Напрямую» — мимо выхода)."""
    dom = Engine.domain_lists(st)
    want = set(dl) | set(nl)
    rules = [dict(r) for r in st["routing"]["rules"]]
    whole = lambda r: r["outbound"] == out and not r.get("balance")
    mine = lambda r: _own_rule(r, out)
    have = {lid for r in rules if mine(r) for lid in r["lists"]}
    for r in rules:
        if mine(r):
            r["lists"] = [lid for lid in r["lists"] if lid in want]
    keep = [r for r in rules if not (mine(r) and not r["lists"])]
    new_rules = []
    for add in ([x for x in dl if x not in have], [x for x in nl if x not in have]):
        if not add:
            continue
        is_dom = add[0] in dom
        # не в правило «только для …»: список, отмеченный в окне выхода, — для всех клиентов
        host = next((r for r in keep if mine(r) and not r.get("protos") and (r["lists"][0] in dom) == is_dom), None)
        if host:
            host["lists"] = host["lists"] + add
        else:
            # без подписи: строка правила сама показывает, что ловит правило и куда ведёт
            new_rules.append({"lists": add, "outbound": out, "enabled": True, "comment": ""})
    if new_rules:
        last = max((i for i, r in enumerate(keep) if whole(r)), default=-1)
        keep[last + 1:last + 1] = new_rules
    return keep


def _after_exit_routing(lists_changed: tuple) -> dict:
    """→ {unread, unread_line}, когда в новых «Сайтах через этот выход» есть строки, которых панель не поняла (domains.unread)."""
    refresh, drop = lists_changed
    if drop:
        lists.delete_cidrs(drop)
    if refresh:
        routing.refresh_now_or_bg(refresh)           # свои сайты выхода со ссылками скачиваются в фоне
        n, line = domains.unread(domains.split_source(store.list_text(refresh))[1])
        if n:
            return {"unread": n, "unread_line": line}
    return {}


def _reverse_port(pc: awgconf.UpstreamConf, current: int | None = None) -> None:
    """Порт обратного выхода (PR #71; этап 3.1, часть 6а) — той же проверкой, что порты серверов (wginput.port_problem): не порт DNS,
    не порт сервера протокола (и выключенного) и не порт другого обратного выхода (EXIT_PORTS), не занятый на хосте."""
    if not (pc.kind == "awg" and pc.listen_port and not pc.endpoint):
        return
    from .. import wginput
    from ..users import ServerManager
    m = wginput.port_problem(pc.listen_port, current, used=wginput.udp_ports_in_use(), others=ServerManager(engine).proto_ports())
    if m:
        bad(m, field="config")


def _call(st: dict, u: dict, body: dict) -> None:
    """На какой адрес этого сервера звонит сервер обратного выхода (PR #71, этап 4): панель стучится к нему с этого же адреса. Основной — без
    записи; выход больше не обратный — записи нет."""
    if not engine.reverse(u):
        u.pop("call", None)
        return
    if "call" not in body:
        return
    v = body["call"]
    with field("call"):
        if v not in (None, "") and v not in inaddr.call_hosts(st):
            bad("err.bad_value")
    if not v or v == engine.srv.client_host(st):
        u.pop("call", None)
    else:
        u["call"] = v


@app.post("/api/upstreams")
def add_upstream(req):
    body = req.json()
    with field("quota_gb"):
        quota = checks.quota_gb(body.get("quota_gb"))
    rates = _exit_rates(body)
    with field("quic"):
        quic = checks.quic(body["quic"]) if "quic" in body else None
    pc = checks.exit_config(body.get("config", ""), strict=True)
    _reverse_port(pc)
    with field("name"):
        name = checks.name(body.get("name"))

    def fn(st):
        with field("fallback"):
            fb = checks.fallback(st, None, body.get("fallback") or "block")      # по умолчанию — «Блокировать» (2026-11-21)
        with field("quota_action"):
            action = checks.quota_action(st, body.get("quota_action"), None)
        u = {"id": new_id("u"), "name": name, "num": Store.free_num(st), "config": pc.raw,
             "enabled": True, "fallback": fb, "created": time.time(),
             "quota": quota, "quota_action": action}
        u.update({k: v for k, v in rates.items() if v})
        if quic and pc.kind == "socks5":
            u["quic"] = True
        with field("bind"):                     # «Подключаться с адреса» (1.25.0); пусто — основной
            if (b := checks.bind(st, body.get("bind"))) and not engine.reverse(u):
                u["bind"] = b
        with field("spare"):                    # «Запасной адрес сервера» (#70)
            if s := checks.spare(body.get("spare"), pc):
                u["spare"] = s
        _call(st, u, body)
        st["upstreams"].append(u)
        for _, rec in protos.routes(st) if body.get("make_default") else ():
            if rec["default"] in ("direct", "block"):
                rec["default"] = "up:" + u["id"]
        with field("routing"):
            ch = apply_exit_routing(st, u["id"], body["routing"], name) if body.get("routing") else (None, None)
        return u["id"], ch
    (uid, ch), changed = routing.mutate_paths(fn)
    engine.exit_ports_known(store.snapshot())
    odd = _after_exit_routing(ch)
    engine.trigger()
    return {"id": uid, **routing.reconnect(changed), **odd}


@app.get("/api/upstreams/{uid}/config")
def get_upstream_config(req, uid):
    u = Store.upstream(store.snapshot(), uid)
    if not u:
        bad("err.not_found", 404)
    return {"config": u["config"]}


def _exit_rates(body: dict) -> dict:
    """Ограничения скорости выхода и ширина его канала (#89: только для балансировки) — каждое со своим полем формы."""
    out = {}
    for k in checks.EXIT_RATES:
        if k in body:
            with field(k):
                out[k] = checks.rate(body[k])
    return out


@app.put("/api/upstreams/{uid}")
def edit_upstream(req, uid):
    body = req.json()
    quota = None
    if "quota_gb" in body:
        with field("quota_gb"):
            quota = checks.quota_gb(body.get("quota_gb"))
    rates = _exit_rates(body)
    with field("quic"):
        quic = checks.quic(body["quic"]) if "quic" in body else None
    pc = None
    if body.get("config"):              # порт обратного выхода — до записи и не под замком состояния: проверка читает файлы серверов
        pc = checks.exit_config(body["config"], strict=True)
        u0 = Store.upstream(store.snapshot(), uid)
        try:
            was = (engine.parsed(u0).listen_port or None) if u0 else None
        except awgconf.ConfigError:
            was = None
        _reverse_port(pc, was)

    def fn(st):
        u = Store.upstream(st, uid)
        if not u:
            bad("err.not_found", 404)
        if "name" in body:
            with field("name"):
                u["name"] = checks.name(body["name"])
            own = Store.lst(st, u.get("own_list") or "")
            if own:
                own["name"] = u["name"]          # свой список сайтов выхода называется как выход
        if "enabled" in body:
            u["enabled"] = checks.flag(body["enabled"])
        if "fallback" in body:
            with field("fallback"):
                u["fallback"] = checks.fallback(st, uid, body["fallback"])
        if "bind" in body:
            with field("bind"):
                if b := checks.bind(st, body["bind"]):
                    u["bind"] = b
                else:
                    u.pop("bind", None)
        if pc:
            # тип выхода не меняется: у AWG и SOCKS5 разные туннели, проверки и поля — это новый выход
            try:
                old_kind = engine.parsed(u).kind
            except awgconf.ConfigError:
                old_kind = None
            if old_kind and pc.kind != old_kind:
                bad("err.exit_kind_change", field="config")
            u["config"] = pc.raw
        if "spare" in body:
            with field("spare"):
                if s := checks.spare(body["spare"], engine.parsed(u)):
                    u["spare"] = s
                else:
                    u.pop("spare", None)
        if engine.reverse(u):               # конфиг стал обратным: ни запасного адреса, ни адреса подключения у него нет
            u.pop("spare", None)
            u.pop("bind", None)
        _call(st, u, body)
        if "quota_gb" in body or "quota_action" in body:        # поменяли одно из двух — второе остаётся до байта: на экране лимит округлён
            lim, acts = quota if "quota_gb" in body else u.get("quota"), "quota_action" in body
            with field("quota_action"):
                action = checks.quota_action(st, body["quota_action"], uid) if acts else u.get("quota_action")
            if lim != u.get("quota") or acts and action != (engine.quota_target(u) or "notify"):
                u["quota_hit"] = u["quota_warned"] = None   # события квоты — заново
            u["quota"], u["quota_action"] = lim, action
        for k, v in rates.items():
            if v:
                u[k] = v
            else:
                u.pop(k, None)
        if quic is not None:
            try:
                socks = engine.parsed(u).kind == "socks5"
            except awgconf.ConfigError:
                socks = False
            if quic and socks:
                u["quic"] = True
            else:
                u.pop("quic", None)
        if body.get("routing"):
            with field("routing"):
                return apply_exit_routing(st, uid, body["routing"], u["name"])
        return None, None
    ch, changed = routing.mutate_paths(fn)
    engine.exit_ports_known(store.snapshot())
    odd = _after_exit_routing(ch)
    engine.trigger()
    return {"ok": True, **routing.reconnect(changed), **odd}


@app.delete("/api/upstreams/{uid}")
def del_upstream(req, uid):
    """Удаление выхода. Если он где-то используется, нужен replace — выход, который
    встанет на его место во всех ссылках (без него — ошибка со списком ссылок)."""
    repl = (req.json() if req else {}).get("replace")

    def fn(st):
        u = Store.upstream(st, uid)
        if not u:
            bad("err.not_found", 404)
        target = "up:" + uid
        refs = Store.outbound_refs(st, target)
        if refs and repl is None:
            bad(Msg("err.upstream_in_use", refs=refs[:6]))
        if repl is not None:
            new = checks.outbound(st, repl)
            if new == target:
                bad("err.bad_outbound")
            Store.replace_outbound(st, target, new, u.get("fallback"))
        st["upstreams"] = [x for x in st["upstreams"] if x["id"] != uid]
        for _, rec in protos.routes(st):
            bal = rec.get("balance")
            if bal and uid in (bal.get("skip") or []):
                bal["skip"] = [x for x in bal["skip"] if x != uid]
        own = u.get("own_list")
        if own:
            # свои сайты выхода уходят вместе с ним, а не на замену: список назван по выходу и
            # заполнялся в его окне. Правило, где остался только он, удаляется целиком
            def strip(rules):
                out = []
                for r in rules or []:
                    if own in (r.get("lists") or []):
                        r = {**r, "lists": [x for x in r["lists"] if x != own]}
                        if not r["lists"]:
                            continue
                    out.append(r)
                return out
            st["routing"]["rules"] = strip(st["routing"]["rules"])
            for c in st["clients"].values():
                if c.get("rules"):
                    c["rules"] = strip(c["rules"])
        if own and Store.lst(st, own) and not Store.list_refs(st, own):
            st["lists"] = [x for x in st["lists"] if x["id"] != own]
            return own
        return None
    own, changed = routing.mutate_paths(fn)
    if own:
        lists.delete_cidrs(own)
    engine.traffic.forget_out(uid)
    engine.trigger()
    return {"ok": True, **routing.reconnect(changed)}


@app.post("/api/probe")
def probe(req):
    body = req.json()
    st = store.snapshot()
    out = checks.outbound(st, body.get("outbound"))
    try:
        return engine.probe(out)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)[:300]}

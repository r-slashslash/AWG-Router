"""Адреса сервера на «Маршрутизации» (1.25.0): окна входящего и исходящего адреса («Адреса сервера»).

Входящий: галочка у клиента — он подключается к этому адресу (адрес в его конфиге, chost), снятая — к основному. У дополнительного —
свои порты AmneziaWG и WireGuard и «Это другой сервер (пересылка)» (этап 4 1.27.0, app/inaddr.py).
Исходящий: галочки у мест, где выход «Напрямую» (правила, «По умолчанию», клиенты, резервы выходов, лимиты, бот) — с
этого адреса; у выходов через другой сервер — «Подключаться с адреса» (один на выход). Галочка выход не меняет, только
адрес перед ним; снятая — снова основной адрес."""
from __future__ import annotations

from .. import checks, inaddr, protos, srcaddr
from ..checks import bad
from ..i18n import Msg
from ..panel import app, engine, store
from ..store import Store
from . import routing


def _known(st: dict, a) -> str:
    if a != srcaddr.SYSTEM and a not in srcaddr.out_hosts(st):
        bad(Msg("err.unknown_address", value=str(a)[:60]))
    return a


@app.get("/api/addr-places")
def addr_places(req):
    """Для окна исходящего адреса: места «Напрямую» (ключ, подпись, адрес сейчас; mains — просто «Напрямую» у протоколов с
    разными основными адресами) и выходы (адрес подключения, где стоят). Адрес system — адрес системы (в браузере — его IP). К
    серверу во внутренней сети (inside, #70) выход подключается с него, что бы ни стояло в «Подключаться с адреса»; обратного
    выхода здесь нет — он никуда не подключается (Щ4.01)."""
    st = store.snapshot()
    return {"direct": [{"key": k, "label": label, "addr": srcaddr.addr_of(st, o[f], srcaddr.place_proto(st, k, engine.proto_of)),
                        "mains": len(srcaddr.place_addrs(st, k, o[f], engine.proto_of)) > 1}
                       for k, o, f, label in srcaddr.places(st)],
            "exits": [{"id": u["id"], "name": u["name"], "addr": engine.exit_addr(st, u), "inside": engine.exit_inside(u),
                       "refs": Store.outbound_refs(st, "up:" + u["id"])[:4]} for u in st["upstreams"] if not engine.reverse(u)],
            "main": srcaddr.main(st) or srcaddr.SYSTEM}


@app.put("/api/addr-out")
def put_addr_out(req):
    """{"addr", "direct": [ключи мест], "exits": [id выходов]}: отмеченные — с этого адреса, снятые с него — основной."""
    body = req.json()
    keys = body.get("direct") or []
    ids = body.get("exits") or []
    if not isinstance(keys, list) or not isinstance(ids, list):
        bad("err.bad_value")

    def fn(st):
        a = _known(st, body.get("addr"))
        for k, o, f, _ in srcaddr.places(st):
            p = srcaddr.place_proto(st, k, engine.proto_of)
            if k in keys and srcaddr.addr_of(st, o[f], p) == a:
                continue        # уже с него: просто «Напрямую» общего правила не становится выбранным адресом — у клиентов
                                # WireGuard со своим основным он сменился бы сам собой
            if k in keys:
                o[f] = srcaddr.fold(st, srcaddr.PFX + a, srcaddr.place_protos(st, k, engine.proto_of))
            elif srcaddr.addr_of(st, o[f], p) == a:
                o[f] = srcaddr.DIRECT                       # снятая галочка — основной адрес
        for u in st["upstreams"]:
            if engine.exit_inside(u) or engine.reverse(u):
                continue        # исходящий адрес ему ни при чём
            if u["id"] in ids:
                if b := checks.bind(st, a):
                    u["bind"] = b
                else:
                    u.pop("bind", None)
            elif srcaddr.bind_of(st, u) == a:
                u.pop("bind", None)
        srcaddr.normalize(st)
    _, changed = routing.mutate_paths(fn)
    engine.trigger()
    return {"ok": True, **routing.reconnect(changed)}


@app.put("/api/addr-in")
def put_addr_in(req):
    """{"host", "main", "clients": [ключи], "ports": {протокол: порт}, "relay"}: отмеченные клиенты подключаются к этому адресу, снятые с
    него — к основному. main — окно основного адреса: дополнительным бывает тот же самый IP, со своим портом (Р33), и по одному адресу их не
    различить; нет поля (страница прежней версии) — основной, когда адрес и есть основной. ports и relay — у дополнительного; нет поля —
    остаются. → у кого адрес или порт в конфиге поменялся (им нужен новый конфиг)."""
    body = req.json()
    pks = body.get("clients") or []
    if not isinstance(pks, list):
        bad("err.bad_value")
    st0 = store.snapshot()
    host = str(body.get("host") or "")
    # у каждого протокола свой входящий адрес и свои дополнительные (С10): основной и выбор — по протоколу клиента
    mains = {p: engine.srv.client_host(st0, None, p) for p in protos.PROTOS}
    choices = {p: engine.srv.host_choices(st0, p) for p in protos.PROTOS}
    if not any(host == mains[p] or host in choices[p] for p in protos.PROTOS):
        bad("srv.bad_client_host")
    extra = {p for p in protos.PROTOS if host in inaddr.listed(st0, p)}
    main = checks.flag(body["main"]) if "main" in body else host in mains.values()
    if not main and not extra and host not in mains.values():
        main = True                 # адрес панели, а не из списка: как раньше, выбирается у клиента
    known = {c["public_key"]: (c.get("name") or c["public_key"][:8], c.get("proto") or "awg") for c in engine.clients}

    def end(p: str) -> str | None:
        """Что записать отмеченному клиенту протокола p: этот адрес или None — «как у всех»."""
        return None if host == mains[p] and (main or p not in extra) else host
    for pk in pks:
        p = known.get(pk, (None, "awg"))[1]
        if pk in known and host != mains.get(p) and host not in choices.get(p, ()):
            bad("srv.bad_client_host")          # адрес другого протокола: у сервера этого клиента его нет
    rec = None
    if extra and not main and ("ports" in body or "relay" in body):
        now = inaddr.rec(st0, host)
        rec = engine.srv.in_ports(st0, host, body["ports"] if "ports" in body else {p: now.get(p) for p in protos.CONFIGS},
                                  body.get("relay", inaddr.relay(st0, host)))
    port = {p: engine.srv.server_port(p) for p in protos.CONFIGS}

    def at(st, pk, p):
        return engine.srv.client_host(st, pk, p), engine.srv.client_port(st, pk, p, port.get(p) or 0)

    def fn(st):
        m = st.setdefault("chost", {})
        before = {pk: at(st, pk, p) for pk, (_, p) in known.items()}
        if rec is not None:
            st["settings"].setdefault(inaddr.KEY, {})[host] = rec
            inaddr.tidy(st)
            engine.srv.tidy_calls(st)
        for pk, (_, p) in known.items():
            own = m.get(pk) if m.get(pk) in choices.get(p, ()) else None       # действующий (users.own_host, Ч5.01)
            if pk in pks:
                if end(p) is None:
                    m.pop(pk, None)
                else:
                    m[pk] = host
            elif own == host and end(p) is not None:
                m.pop(pk, None)
        return [name for pk, (name, p) in known.items() if at(st, pk, p) != before[pk]]
    moved = store.mutate(fn)
    if rec is not None:
        engine.in_ports_known(store.snapshot())
        engine.addrs_wake()             # пересылка — адрес с сервера снять сейчас, снова свой — поставить
        engine.trigger()
    return {"ok": True, "moved": moved}

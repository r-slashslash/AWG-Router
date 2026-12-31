"""Состояние для браузера (/api/state, опрашивается каждые несколько секунд), общие настройки,
«Применить заново» и отладка."""
from __future__ import annotations

import hashlib
import json
import time

from .. import (awgconf, checks, clbal, config, groups, hostnet, inaddr, limits, lists, notify, protos,
                selfupdate, system, totp, users, wginput)
from ..checks import field
from ..i18n import Msg
from ..panel import (app, engine, notifier, panel_origin, panel_url, store, tls, updates)
from ..store import Store
from ..traffic import month_key
from . import auth, clients, routing, server, telegram
from ..engine.common import KERNEL_MIN

# -------------------------------------------------------------------- state
def _upstream_view(st: dict, u: dict, bal_members: set | None = None, bal_counts: dict | None = None) -> dict:
    if bal_members is None:
        bal_members = {m["id"] for m in engine.balance_members(st)}
    if bal_counts is None:
        bal_counts = engine.balancer.counts()
    try:
        pc = engine.parsed(u)
        info = {"endpoint": pc.endpoint, "address": pc.address, "mtu": pc.mtu,
                "listen_port": pc.listen_port or None,
                "version": pc.version, "kind": pc.kind, "own_list": u.get("own_list"),
                "socks_user": pc.socks.get("user") if pc.kind == "socks5" else None,
                "quic": bool(u.get("quic")) if pc.kind == "socks5" else True,
                "config_error": None}
    except awgconf.ConfigError as e:
        info = {"config_error": str(e)}
    eff = engine.resolve("up:" + u["id"], st)
    return {"id": u["id"], "name": u["name"], "num": u["num"],
            "iface": f"{config.IFACE_PREFIX}{u['num']}", "enabled": u.get("enabled", True),
            "fallback": u.get("fallback", "direct"), "created": u.get("created"),
            "bind": u.get("bind") or "",                # «Подключаться с адреса» (1.25.0): пусто — основной
            "call": u.get("call") or "",                # на какой адрес звонит сервер обратного выхода (этап 4): пусто — основной
            "spare": u.get("spare") or "",              # «Запасной адрес сервера» (#70); идёт ли по нему сейчас — в health
            "inside": engine.exit_inside(u),            # сервер во внутренней сети: исходящий адрес ни при чём (#70)
            **info, "health": engine.health.get(u["id"], {"state": "down"}), "effective": eff,
            "refs": Store.outbound_refs(st, "up:" + u["id"]),
            "quota": u.get("quota"), "quota_action": engine.quota_target(u) or "notify",
            "over_quota": bool(u.get("quota")) and engine.traffic.out_used(u["id"]) >= u["quota"],
            "traffic": engine.traffic.out_view(u["id"]),
            "rate_down": u.get("rate_down"), "rate_up": u.get("rate_up"),
            "width_down": u.get("width_down"), "width_up": u.get("width_up"),
            # сейчас, байт/с: [от клиентов, к клиентам]
            "speed": [round(x) for x in engine.balancer.rate(u["id"])],
            "balance": u["id"] in bal_members, "bal_clients": bal_counts.get(u["id"], 0)}


def _servers_at(t) -> dict[str, dict]:
    """Где серверы протоколов («Система» → «Подключение к серверам»): контейнер или служба на хосте, интерфейс, конфиг — и у того, что
    сейчас не работает. Прокси SOCKS5 — свой контейнер в обоих режимах, интерфейса клиентов и конфига у него нет."""
    if t is None:
        return {}
    srv, host = users.server_of(t), t.kind == "host"
    hd = wginput.host_dir(ask=False) if host else None
    return {"awg": {"at": f"awg-quick@{srv.iface}" if getattr(srv, "base_kind", srv.kind) == "host" else srv.container, "iface": srv.iface, "conf": srv.conf_path},
            "wg": {"at": system.WG_UNIT if host else config.WG_NAME, "iface": config.WG_IFACE,
                   "conf": f"{hd}/{config.WG_IFACE}.conf" if hd else "" if host else wginput.CONF},
            "socks": {"at": config.SOCKS_NAME}}


# что не работает (Engine.server_problem) → строка шапки
SERVER_PROBLEMS = {"hand": Msg("srv.awg_stopped"), "awg": Msg("srv.no_awg"), "wg": Msg("srv.no_wg"),
                   "socks": Msg("srv.no_socks"), "dns": Msg("srv.no_dns")}


def _bal_protos(st: dict, members: dict[str, set]) -> dict[str, dict]:
    """Балансировка «По умолчанию» каждого протокола (Р16): {протокол: {"members": рабочие выходы, "clients": {выход: сколько его
    клиентов на нём}}} — у протокола без своей записи выходы общие с AmneziaWG, а клиенты — его."""
    by: dict[str, dict] = {p: {} for p in protos.PROTOS}
    for pk, uid in engine.bal.items():
        by[engine.proto_of(pk)][pk] = uid
    return {p: {"members": sorted(members[p if p in members else "awg"]), "clients": _counts(st, by[p])} for p in protos.PROTOS}


def _counts(st: dict, plan: dict) -> dict[str, int]:
    """{ключ: id выхода} → {id выхода: сколько клиентов}: у клиента из устройств выход один, и он — один человек."""
    out: dict[str, int] = {}
    for _, uid in {(groups.of(st, pk), uid) for pk, uid in plan.items()}:
        out[uid] = out.get(uid, 0) + 1
    return out


def _state_tag(out: dict) -> str:
    """Отпечаток состояния для опроса браузера: тот же отпечаток — вкладку перерисовывать незачем (тысяча
    клиентов — четверть секунды на компьютере и секунды на телефоне). Время, процессор и память меняются на
    каждом запросе и в отпечаток не входят — их браузер получает всегда."""
    def plain(v):
        return v.to_json() if isinstance(v, Msg) else str(v)
    return hashlib.sha256(json.dumps(out, default=plain).encode()).hexdigest()[:20]


def _header(req, name: str) -> str | None:
    return req.headers.get(name) if req is not None and getattr(req, "headers", None) else None


@app.get("/api/state")
def get_state(req):
    """Состояние для браузера. Заголовок X-State-Tag с отпечатком прошлого ответа: ничего не изменилось —
    короткий ответ {"same": true} со временем, процессором, памятью и скоростью клиентов (без сжатия и разбора
    всего состояния)."""
    out = _state_view()
    last = out["engine"].pop("last_reconcile")
    out["tag"] = _state_tag(out)
    out["engine"]["last_reconcile"] = last
    vol = {"now": time.time(),
           # демо: постоянные числа — снимки README не меняются от загрузки машины, где их снимали
           "system": {"cpu": 7.0, "cores": 2, "load": [0.14, 0.11, 0.09], "mem": [770 * 2**20, 2 * 2**30]}
           if config.DRY_RUN else hostnet.system_view(),
           # скорость клиентов сейчас (список клиентов, 1.23.0): меняется на каждом замере — вне отпечатка. Только когда
           # браузер на вкладке «Клиенты» (X-Speeds: 1, решение владельца 2026-11-27): на других её не показывают
           "speeds": engine.client_speeds() if _header(req, "X-Speeds") == "1" else {}}
    seen = _header(req, "X-State-Tag")
    if seen and seen == out["tag"]:
        return {"same": True, "tag": out["tag"], "last_reconcile": last, **vol}
    return {**out, **vol}


def _dial_view(st: dict, c: dict) -> dict | None:
    """Сервер звонит клиенту сам (сторона B обратного выхода, этап 3.1, часть 6б; строка в окне клиента и пометка в боте — этап 3.2):
    to — как вписано, at — куда звонит сейчас (None — имя ещё не разобрано), called — последнее рукопожатие («дозвонился N с назад»;
    None — ни разу с запуска сервера)."""
    v = (st.get("dial") or {}).get(c["public_key"])
    if not v:
        return None
    host, port = awgconf.split_endpoint(v)
    ip = engine.name_ip(host, wake=False, ask=False)
    return {"to": v, "at": awgconf.hostport(ip, port) if ip else None, "called": (c.get("live") or {}).get("handshake") or None}


def _state_view() -> dict:
    st = store.snapshot()
    t = engine.target
    bal_protos = {p: {m["id"] for m in engine.balance_members(st, p)} for p, _ in protos.routes(st)}
    bal_members = set().union(*bal_protos.values())     # рабочие выходы балансировок «По умолчанию» — всех протоколов
    bal_counts = _counts(st, engine.bal)
    # Адрес панели и ссылки — один раз на запрос: share_url() на каждого клиента заново копировал всё
    # состояние (panel_url → snapshot), и ответ на тысячу клиентов со ссылками занимал полторы секунды.
    origin = panel_origin()
    share_of: dict = {}
    for tok, sh in st.get("shares", {}).items():
        share_of.setdefault(sh.get("pk"), tok)
    bot_name = telegram.bot.username()      # приглашение клиента в бота — по тому же ключу, что личная ссылка
    rows = []
    for c in engine.clients:
        cid = groups.of(st, c["public_key"])        # устройство — с выходом, правилами, лимитом и ссылкой своего клиента (#88)
        cp = groups.rec(st, cid)
        pol = engine.policy_for(st, c["public_key"])
        out = engine.default_out(st, c["public_key"], pol)
        rows.append({
            # выключен ли сервер, браузер видит по protos_on — у всех протоколов; сети за клиентом — дело правил, а не вкладки
            **{k: v for k, v in c.items() if k not in ("srv_off", "nets")},
            "traffic": groups.device_view(st, engine.traffic, c["public_key"]),
            # новое устройство ждёт правил с его адресом (доли секунды — users.add_devices): оно не «отключено»
            **({"wait": True} if groups.waits(st, c["public_key"]) else {}),
            "limits": limits.view(st.get("limits", {}).get(cid)),
            "share_url": f"{origin}/s/{share_of[cid]}" if cid in share_of else None,
            "bot_url": f"https://t.me/{bot_name}?start={share_of[cid]}" if bot_name and cid in share_of else None,
            "cps": clients.cps_view(st.get("cps", {}).get(c["public_key"])),
            "host": engine.srv.own_host(st, c["public_key"], c.get("proto") or "awg"),
            "dial": _dial_view(st, c),
            "policy": {"outbound": cp.get("outbound", "inherit"),
                       "rules_mode": cp.get("rules_mode", "inherit"),
                       "rules": cp.get("rules") or [], "note": cp.get("note", ""),
                       # своя балансировка клиента (#93): её выходы и «Если все выходы недоступны»
                       **{k: cp[k] for k in clbal.KEYS if k in cp}},
            "default": out,
            # трафик по своим правилам за месяц — только у клиентов со своими правилами (раздел «Правила клиентов»);
            # остальным окно клиента берёт его отдельным запросом (/api/rule-traffic/…): опрос не должен расти
            **({"rule_traffic": groups.rules_used(st, engine.traffic, cid)}
               if cp.get("rules_mode") == "custom" else {}),
            "balanced": pol["balanced"] and out != pol["default"],
            "effective": engine.resolve(out, st, proto=pol["proto"]),
        })
    rows.sort(key=lambda c: tuple(int(x) for x in (c.get("ip") or "255.255.255.255").split(".")))
    return {
        # клиенты из нескольких устройств (#88): имя, включён ли целиком, трафик вместе; их нет — нет и поля
        **({"groups": {cid: {"name": st["groups"][cid]["name"], "enabled": groups.client_on(st, cid, pks), "devices": groups.alive(st, pks),
                             "traffic": groups.view(st, engine.traffic, cid, history=False, pks=pks)}
                       for cid, pks in groups.by_client(st).items()}} if st.get("groups") else {}),
        "demo": config.DRY_RUN,
        # «Где работает» — сервер AmneziaWG (в режиме контейнера с 1.27.0 — вход, а не маршрутизатор)
        # выключенный выключателем (этап 2.3, часть 1б) — off: true, kind — чем он был бы включённым
        "target": {"container": srv.container, "kind": getattr(srv, "base_kind", srv.kind), "pid": srv.pid,
                   "iface": srv.iface, "conf": srv.conf_path,
                   # контейнера нет, а WireGuard и SOCKS5 работают (Ч2а2.01): клиенты и «Сервер» — на месте, в шапке — target_error
                   "exists": srv.exists or bool(getattr(srv, "missing", False)),
                   "off": isinstance(srv, system.AwgOff),
                   # остановлен командой Docker при включённом выключателе (этап 2.3, часть 1г) — «Где работает», часть 4
                   "hand": bool(getattr(srv, "hand", False))} if (srv := users.server_of(t)) else None,
        "panel": {"url": panel_url(), "access": "ssh" if config.PANEL_HOST.startswith("127.") else "public",
                  "tls": tls.status(), "mode": config.AWG_MODE, "ip": engine.srv.public_host(st)},
        "target_error": engine.target_error,
        # серверы протоколов (Ч2б2.14): что работает сейчас — вкладка «Сервер» по этому узнаёт, что её шапка устарела; что не
        # работает дольше 20 с — шапка панели; все выключены — «Все серверы выключены», а не «Работает»
        "servers": dict(engine.servers), "all_off": engine.all_servers_off(), "servers_at": _servers_at(t),
        "server_problem": SERVER_PROBLEMS.get(engine.server_problem()),
        "engine": {"last_apply": engine.last_apply, "last_reconcile": engine.last_reconcile,
                   "last_error": engine.last_error, "ruleset_size": len(engine.ruleset)},
        "phase": engine.phase(),
        # включённые протоколы (этап 3.1, часть 2а): по строке «По умолчанию» на каждый, кнопки «Для клиентов»
        "protos_on": [p for p in protos.PROTOS if protos.is_on(st, p)],
        # protos — свои «По умолчанию» остальных протоколов (этап 3.1, Р16); нет в списке — туда же, куда AmneziaWG
        "routing": {**st["routing"], "protos": {p: r for p, r in protos.routes(st) if p != "awg"}},
        "hosts": {"default": engine.srv.client_host(st), "choices": engine.srv.host_choices(st),
                  # у каждого протокола свои (С10): окно клиента WireGuard выбирает из своих (этап 3.2)
                  # extra — дополнительные (среди них бывает и сам основной адрес, со своим портом); port — порт сервера, как его видел проход
                  "by_proto": {p: {"default": engine.srv.client_host(st, None, p), "choices": engine.srv.host_choices(st, p),
                                   "extra": inaddr.listed(st, p), "port": engine.in_server_ports.get(p)} for p in protos.PROTOS},
                  "ports": engine.in_ports_view(st)},       # свои порты адресов и «пересылка» (этап 4)
        "addrs": engine.addrs_view(st),         # исходящие и входящие адреса сервера (1.25.0)
        "global_effective": engine.resolve(engine.default_out(st, None), st),
        "proto_effective": {p: engine.resolve(engine.default_out(st, "@" + p), st, proto=p) for p in protos.PROTOS},
        "settings": {**st["settings"], "telegram": notify.public_view(notify.cfg_of(st))},
        "security": {"totp": bool(totp.load()), "session_hours": auth.SESSION_TTL // 3600,
                     "password_custom": bool(auth.custom_password())},
        "version": {**updates.status(), "update": selfupdate.status()},
        "month": month_key(),
        "notify_error": notifier.last_error,
        "notify_pending": len(notifier.pending),
        "tg_bot": telegram.bot.view(),
        # бот сейчас идёт запасным путём: выбранный не отвечает (notify.Paths, 1.23.0)
        "tg_path": notify.paths.view(notify.cfg_of(st)["via"]),
        "upstreams": [_upstream_view(st, u, bal_members, bal_counts) for u in st["upstreams"]],
        "balance": {"members": sorted(bal_members), "new": engine.bal_new, "protos": _bal_protos(st, bal_protos)},
        "shaping": engine.shape_state and {k: v for k, v in engine.shape_state.items() if k != "sig"},
        "direct_traffic": engine.traffic.out_view("direct"),
        "server_traffic": engine.traffic.server_view(),
        "awg_engine": {"module": engine.module_info(), "server": engine.server_engine,
                       "exits_now": engine.exit_engine(st), "exits_wg": engine.wg_exits_engine(),
                       "fallback": engine.kernel_fallback,
                       "forced": None if config.EXIT_ENGINE == "auto" else config.EXIT_ENGINE,
                       "old": engine.module_warn, "min": KERNEL_MIN, **server.engine_offer(t)},
        "acct": {"state": engine.acct_state, "error": engine.acct_error},
        # трафик по правилам за месяц (1.24.0): {id правила | "_default": [rx, tx]}; state — ok | off | None
        "rule_traffic": {"state": engine.racct_state, "rules": engine.traffic.rules_month(),
                         "limits": engine.limits_on()},       # ограничение скорости правил действует (1.24.0)
        # балансировка в правилах (1.24.0): {правило | «клиент|правило»: {id выхода: сколько клиентов на нём}}
        "rule_balance": {g: _counts(st, p) for g, p in (engine.rbal_plan or {}).items()},
        "lists": [{**routing.list_view(l), "refs": Store.list_refs(st, l["id"])} for l in st["lists"]],
        "sni": engine.sni_view(),
        "clients": rows,
        "events": engine.events[-40:][::-1],
        "country_codes": lists.COUNTRY_CODES,
    }


# ----------------------------------------------------------------- settings
@app.put("/api/settings")
def put_settings(req):
    body = req.json()

    def fn(st):
        s = st["settings"]
        if "list_update_hours" in body:
            s["list_update_hours"] = checks.list_update_hours(body["list_update_hours"])
        if "on_stop" in body:
            s["on_stop"] = checks.on_stop(body["on_stop"])
        if "panel_name" in body:
            if v := checks.panel_name(body["panel_name"]):
                s["panel_name"] = v
            else:
                s.pop("panel_name", None)
        if "shaping" in body:
            if v := checks.shaping_limits(body["shaping"], strict=True):
                s["shaping"] = v
            else:
                s.pop("shaping", None)
        if "own_src" in body:
            with field("own_src"):
                if v := checks.own_src(st, body["own_src"]):
                    s["own_src"] = v
                else:
                    s.pop("own_src", None)
    store.mutate(fn)
    if "shaping" in body or "on_stop" in body:       # «Когда панель останавливают» — и файл правил «до панели» сразу по нему (Ю2.03)
        engine.trigger()
    return {"ok": True}


@app.post("/api/reapply")
def reapply(req):
    engine.applied_hash = None
    engine._up_fail.clear()          # «Применить заново» — и выходы на паузе после ошибок пробуем сразу
    engine.trigger()
    return {"ok": True}


@app.get("/api/debug")
def debug(req):
    t = engine.target
    rules = routes = ""
    if t and not config.DRY_RUN:
        rules = (t.ns(["ip", "rule", "show"], check=False)).stdout
        parts = []
        for r in list(engine.rt.values()):
            table = str(config.TABLE_BASE + r.num)
            out = (t.ns(["ip", "route", "show", "table", table],
                                           check=False)).stdout
            parts.append(f"# table {table} ({r.iface})\n{out}")
        routes = "\n".join(parts)
    # большие наборы адресов сокращаем, чтобы страница не тормозила
    short, skip = [], 0
    for line in engine.ruleset.splitlines():
        if line.startswith("\t\t\t") and "goto" not in line:
            skip += 1
            if skip <= 2:
                short.append(line)
            elif skip == 3:
                short.append("\t\t\t…")
            continue
        skip = 0
        short.append(line)
    return {"ruleset": "\n".join(short), "ip_rules": rules, "routes": routes,
            "commands": getattr(engine._fake, "log", [])[-60:] if config.DRY_RUN else []}

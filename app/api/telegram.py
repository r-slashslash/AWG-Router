"""Telegram: настройки уведомлений и управление панелью из бота. bot_ops — те же действия, что за
кнопками панели в браузере."""
from __future__ import annotations

import logging
import os
import re
import secrets
import time
from types import SimpleNamespace

from .. import (awgconf, checks, config, groups, hostnet, notify,
                protos, selfupdate, tgbot)
from ..checks import bad
from ..i18n import Msg, msg_of
from ..panel import (app, engine, notifier, panel_url, store, tls, updates,
                     user_errors)
from ..store import Store
from ..version import VERSION
from . import backup, clients, routing

log = logging.getLogger("awgr")
# ---------------------------------------------------------------- telegram
def _tg_draft(body: dict) -> dict:
    """Настройки из формы поверх сохранённых (пустой токен = оставить прежний)."""
    st = store.snapshot()
    return checks.telegram(st, notify.cfg_of(st), body)


@app.put("/api/telegram")
def put_telegram(req):
    c = _tg_draft(req.json())
    # «Включить бот» (1.23.0) — главный выключатель: нужен токен; номер чата — для уведомлений, управления и
    # копий (бот только для клиентов по приглашению работает и без него)
    if c["enabled"] and not c["token"]:
        bad("err.tg_incomplete", field="token")
    if c["enabled"] and not c["chat_id"] and (c["control"] or c["backup"] != "off" or any(c["events"].values())):
        bad("err.tg_incomplete", field="chat_id")
    if c["control"] and c["chat_id"].startswith("@"):
        # @имя можно освободить и занять другому человеку, а в публичной группе с этим именем пишут
        # все её участники: команды (выключить клиентов, прислать копию) — только из чата с числовым ID
        bad("err.tg_control_id", field="chat_id")
    store.mutate(lambda st: st["settings"].__setitem__("telegram", c))
    bot.wake.set()             # бот сразу видит новые настройки, не дожидаясь паузы
    return {"ok": True}


@app.post("/api/telegram/test")
def telegram_test(req):
    c = _tg_draft(req.json())
    if not (c["token"] and c["chat_id"]):
        bad("err.tg_incomplete")
    try:
        notify.send(c["token"], c["chat_id"], notify.render(c["lang"], "test", notifier.host_fn(store.snapshot())),
                    c["via"])
    except notify.NotifyError as e:
        bad(Msg("err.tg_failed", error=msg_of(e)), 502)
    return {"ok": True}


@app.post("/api/telegram/backup")
def telegram_backup(req):
    """Отправить резервную копию в чат сейчас (с настройками из формы)."""
    c = _tg_draft(req.json())
    if not (c["token"] and c["chat_id"]):
        bad("err.tg_incomplete")
    try:
        backup.send_backup(c)
    except notify.NotifyError as e:
        bad(Msg("err.tg_failed", error=msg_of(e)), 502)
    now = time.time()
    store.mutate(lambda st: st["settings"].setdefault("telegram", notify.defaults())
                 .update(backup_last=now, backup_error=None))
    return {"ok": True, "encrypted": bool(c["backup_pw"])}


@app.post("/api/telegram/detect")
def telegram_detect(req):
    """«Найти» Chat ID — по коду подтверждения (Л6.03): первое нажатие даёт код (AWG-NNNNNN), человек отправляет его
    боту в нужный чат, второе нажатие берёт только чат с сообщением, где этот код (в группе и канале — от любого
    участника). Раньше брался чат, который писал боту последним: написал посторонний между сообщением владельца и
    «Найти» (имя бота видно в каждом приглашении клиента) — «Сохранить» не глядя отдавало ему управление панелью и копии
    со всеми закрытыми ключами. fresh — страница этого кода ещё не показывала (открыли заново, другой браузер): новый
    код, чтобы на экране всегда был тот, что ждёт сервер. → {"code"} (отправьте код) или {"id", "title"}."""
    body = req.json()
    c = _tg_draft(body)
    if not c["token"]:
        bad("err.tg_token")
    bid, now = c["token"].split(":", 1)[0], time.time()
    code, until = _codes.get(bid, ("", 0.0))
    if not code or now > until or (isinstance(body, dict) and body.get("fresh") is True):
        code = f"AWG-{secrets.randbelow(10 ** 6):06d}"          # 6 цифр: за 10 минут перебором не угадать
        _codes[bid] = (code, now + DETECT_SEEN)
        return {"code": code, **_bot_name(c)}
    has = lambda text: code.lower() in str(text or "").lower()   # noqa: E731

    def accept(u):
        ch = bot._seen(u)               # и здесь — без чатов клиентов и нажатий кнопок
        return ch if ch and has(notify.text_of(u)) else None
    # Бот, который уже читает сообщения (управление или приглашения клиентов), забирает их сам — Telegram
    # отдаёт их кому-то одному, а второй запрос в это время получает 409. Тогда — сообщения, которые бот видел
    seen = [{"id": m["id"], "title": m["title"]} for m in reversed(bot.recent)
            if m.get("bot") == bid and now - m.get("t", 0) < DETECT_SEEN and has(m.get("text"))]
    try:
        chats = notify.detect_chats(c["token"], c["via"], accept=accept)
    except notify.NotifyError as e:
        if not seen:
            bad(Msg("err.tg_failed", error=msg_of(e)), 502)
        chats = []
    found = list({ch["id"]: ch for ch in [*chats, *seen]}.values())
    if len(found) > 1:
        _codes.pop(bid, None)           # код пришёл из двух чатов — ни один не берём, следующее нажатие — новый код
        bad("err.tg_code_many", 409)
    if not found:
        bad(Msg("err.tg_no_code", code=code), 404)
    _codes.pop(bid, None)
    return found[0]


def _bot_name(c: dict) -> dict:
    """Имя бота для готовой команды группы (Т10): в группе бот, если он не администратор, видит только адресованные ему
    команды — код обычным сообщением до него не доходил. → {"bot": имя} или {} (Telegram не ответил — без команды).
    Знакомое имя (бот запомнил своё, или его уже узнавали) — сразу; иначе один getMe выбранным путём не дольше
    GETME_SECS: при молчащем Telegram код ждал его 15 с, а с запасными путями дольше (проверка У, У5)."""
    bid = c["token"].split(":", 1)[0]
    me = getattr(bot, "_st", {}).get("me") or {}
    name = me.get("username") if me.get("bot") == bid else _names.get(bid)
    if not name:
        try:
            me = notify._post_once(c["token"], "getMe", b"{}", "application/json", GETME_SECS, c["via"])
        except Exception:  # noqa: BLE001
            return {}
        name = me.get("username") if isinstance(me, dict) else None
    if not (isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_]{3,64}", name)):
        return {}
    _names[bid] = name
    return {"bot": name}


GETME_SECS = 3
_names: dict[str, str] = {}             # номер бота (из токена) → его имя (getMe)


DETECT_SEEN = 600           # код «Найти» и сообщения, которые бот видел, годятся 10 минут
_codes: dict[str, tuple[str, float]] = {}       # номер бота (из токена) → (код подтверждения «Найти», до какого времени)


# --------------------------------------------------- управление из Telegram
def set_default_outbound(out: str, ps: list[str] | None = None) -> bool:
    """«Сделать по умолчанию» в боте: выход out — «По умолчанию» у клиентов протоколов ps (None — всех включённых), их балансировка
    выключается; остальные — как были. → сменился ли у кого путь: открытое прежним выходом оборвётся, как из окна «Маршрутизация»
    (Щ2.05)."""
    def fn(st):
        new = checks.outbound(st, out)
        shown = routing.switched_on(st)
        if ps is not None and not set(ps) <= set(shown):
            bad("err.bad_value")
        # set_defaults понимает список как кнопки окна выхода: не названный, у кого этот выход уже по умолчанию, ушёл бы «Напрямую»
        have = [p for p in shown if (r := protos.route(st, p))["default"] == new and not (r.get("balance") or {}).get("on")]
        routing.set_defaults(st, new, [p for p in shown if ps is None or p in ps or p in have], shown)
    _, changed = routing.mutate_paths(fn)
    engine.trigger()
    return changed


def balance_back(p: str) -> bool:
    """«Вернуть балансировку» в боте. → сменился ли у кого путь."""
    _, changed = routing.mutate_paths(lambda st: routing.balance_back(st, p))
    engine.trigger()
    return changed


def exit_kind(u: dict) -> str | None:
    """Чем сервер подключается к выходу: awg | wg | socks — как пометка на его карточке; конфиг не разбирается — None."""
    try:
        pc = engine.parsed(u)
    except awgconf.ConfigError:
        return None
    return "socks" if pc.kind == "socks5" else "awg" if pc.version else "wg"


def _list_name(lid) -> str:
    l = Store.lst(store.snapshot(), lid or "")
    if not l:
        return str(lid or "?")
    return l["source"].upper() if l["kind"] == "country" else (l.get("name") or l["id"])


def _bot_status() -> dict:
    st = store.snapshot()
    t = engine.target
    ts = tls.status()
    # то же, что шапка панели (Ч2б2.14): нет цели — «сервер AmneziaWG недоступен», включённый сервер лежит — какой, выключены
    # все — «Все серверы выключены»
    bad = "awg" if not (t and t.exists) or engine.target_error else engine.server_problem()
    return {"host": notifier.host_fn(st), "server_ok": not bad and not engine.all_servers_off(),
            "server_bad": {"hand": "awg"}.get(bad, bad), "all_off": engine.all_servers_off(),
            "month_bytes": sum(engine.traffic.used(c["public_key"], "month") for c in engine.clients),
            "server_traffic": engine.traffic.server_view(),
            "version": updates.status(),
            "cert_until": ts.get("expires") if ts.get("active") in ("letsencrypt", "custom") else None}


def _bot_host_info() -> dict:
    """Экран бота «Сервер › Состояние»: серверы протоколов (Р23, Р29), адреса, время работы, память, ядра и нагрузка CPU хоста."""
    sv, v4, v6 = {}, None, []
    try:
        sv = engine.srv.server_view()
        addrs = sv.get("addrs") or {}
        v4, v6 = addrs.get("v4"), addrs.get("v6") or []
    except Exception as e:  # noqa: BLE001 — сервер не найден: показываем то, что есть
        log.info("bot host info: %s", e)
    st = store.snapshot()
    states = engine.server_states()
    wg, sx = sv.get("wg") or {}, sv.get("socks") or {}
    servers = {
        "awg": {"version": sv.get("version") or "", "port": sv.get("port")},
        "wg": {"port": wg.get("port")},
        "socks": {"port": sx.get("port"), "accept": protos.socks_accept(st)}}
    for p, v in servers.items():
        # цели нет вовсе — о серверах проход ничего не знает: выключенные — по настройкам, остальные лежат
        v["state"] = states.get(p) or ("down" if protos.is_on(st, p) else "off")
        if p in protos.CONFIGS and v["state"] == "on":
            v["engine"] = engine.link_engine(p)
    dns = engine.dns_view()
    if dns:
        # адреса, которые стоят в конфигах клиентов, — включённых серверов VPN; listen в режиме контейнера — адрес маршрутизатора в связи
        addrs = dns.get("addrs") or {}
        dns = {**dns, "names": list(dict.fromkeys(a for p in protos.CONFIGS if servers[p]["state"] != "off" and (a := addrs.get(p))))}
    return {"servers": servers, "v4": v4 or engine.public_v4, "v4_state": engine.public_v4_state,
            "v6": v6[0] if v6 else None, "dns": dns,
            "uptime": hostnet.uptime(), "memory": hostnet.memory(),
            "cores": os.cpu_count(), "load": hostnet.loadavg()}


def _bot_backup(c: dict) -> None:
    backup.send_backup(c)
    now = time.time()
    store.mutate(lambda st: st["settings"].setdefault("telegram", notify.defaults())
                 .update(backup_last=now, backup_error=None))


# Действия для бота — те же функции, что за кнопками панели в браузере.
bot_ops = SimpleNamespace(
    version=VERSION,
    snapshot=store.snapshot,
    status=_bot_status,
    host_info=_bot_host_info,
    clients=lambda: list(engine.clients),               # по строке на ключ; людей из них собирает groups.people
    refresh_clients=engine.trigger,
    resolve=engine.resolve,
    health=lambda uid: engine.health.get(uid, {}),
    over_quota=engine.over_quota,
    # who — клиент: номер или ключ (#88); client_out и balanced — ключ: «По умолчанию» у протоколов разные
    traffic_month=lambda who: store.peek(lambda st: groups.used(st, engine.traffic, who, "month")),
    traffic_view=lambda who: store.peek(lambda st: groups.view(st, engine.traffic, who, history=False)),
    out_view=engine.traffic.out_view,
    acct_ok=lambda: engine.acct_state == "ok",
    used=lambda pk, period: store.peek(lambda st: groups.used(st, engine.traffic, groups.of(st, pk), period)),
    client_out=lambda pk: engine.default_out(store.snapshot(), pk),
    balanced=lambda pk: engine.policy_for(store.snapshot(), pk)["balanced"] and (pk in engine.bal or pk in engine.own_bal),
    set_enabled=clients.set_client_enabled,
    apply_limits=clients.apply_limits,
    add_client=lambda name, proto="awg": user_errors(lambda: engine.srv.add_client(name, proto)),
    delete_client=clients.delete_user,
    vpn_host=lambda: store.peek(engine.srv.client_host),   # «VPN-сервер» на картинке меню — адрес из конфигов
    panel=lambda: {"url": panel_url(), "ssh": config.PANEL_HOST.startswith("127."), "port": config.PANEL_PORT,
                   "host": engine.srv.public_host(store.snapshot()),
                   "user": config.SSH_USER, "sport": config.SSH_PORT},
    client_config=lambda pk: user_errors(lambda: engine.srv.client_config(pk)),
    share=clients.ensure_share,
    share_pk=clients.share_pk,
    share_info=clients.share_info,
    client_name=lambda pk: store.peek(lambda st: groups.title(st, pk)) or
        next((x.get("name") for x in engine.clients if x["public_key"] == pk), ""),
    invite=lambda pk: clients.bot_invite(next(iter(store.peek(lambda st: [
        k for k, v in st.get("shares", {}).items() if v.get("pk") == groups.of(st, pk)])), "")),
    set_default=set_default_outbound,
    protos_on=routing.switched_on,
    can_balance_back=routing.can_balance_back,
    balance_back=balance_back,
    exit_kind=exit_kind,
    exit_reverse=engine.reverse,
    set_client_out=clients.set_client_out,
    probe=engine.probe,
    trace=lambda target: routing.trace_target(None, target),
    list_name=_list_name,
    backup=_bot_backup,
    update_info=updates.status,
    update_state=selfupdate.status,
    start_update=lambda latest: selfupdate.start(VERSION, latest),
    audit=lambda msg: engine.event("info", msg),
)
bot = tgbot.Bot(store, bot_ops, engine.stop_ev)
notifier.client_fn = bot.remind         # напоминания клиентам в их чаты с ботом (срок, лимит)

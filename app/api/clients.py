"""Клиенты: создание и правка, куда они идут, срок и лимит, маскировка I1–I5, свой адрес сервера и
личная ссылка (страница /s/… без входа)."""
from __future__ import annotations

import os
import secrets
import time

from .. import (awgconf, checks, clbal, config, cps, groups, limits, protos)
from ..checks import bad
from ..panel import (STATIC, app, engine, share_url, store, user_errors)
from ..i18n import Msg, MsgError
from .. import users
from ..traffic import month_key
from ..users import UserError
from ..web import HTTPError, Page
from . import routing

# --------------------------------------- чей это ключ (клиент из устройств — #88; этап 3.2, часть 3а)
def whose(pk: str) -> str:
    """Клиент, о котором запрос: ключ устройства → номер клиента «c_…», остальное — как пришло. Выход, правила, срок, лимит и личная
    ссылка — клиента, с какого бы его устройства их ни меняли."""
    return store.peek(lambda st: groups.of(st, pk))


def _opened_for(pk: str, body: dict) -> str:
    """То же для окна клиента: оно говорит, для кого открыто (who). Пока оно было открыто, клиента перенесли устройством к другому —
    тогда отказ: «Сохранить» отдало бы другому выход и лимит из окна, а у того «Блокировать» (Ю3.02). Сам клиент, у которого появилось
    второе устройство, — тот же: его ключ в нём первый."""
    who = whose(pk)
    if isinstance(was := body.get("who"), str) and was != who and groups.is_cid(who) and \
            store.peek(lambda st: groups.members(st, who))[:1] != [was]:
        bad(Msg("err.client_moved", name=store.peek(lambda st: groups.title(st, who))), 409)
    return who


def _here(who: str) -> list[dict]:
    """Устройства клиента who (номер или ключ), какие они сейчас на серверах; нет — отказ «не найден»."""
    pks = store.peek(lambda st: groups.members(st, who))
    cs = [c for c in engine.clients if c["public_key"] in pks]
    if not cs:
        bad("err.not_found", 404)
    return cs


# ----------------------------------------------- срок и лимит трафика клиента
@app.put("/api/limits/{pk:path}")
def put_limits(req, pk):
    """Срок, лимит и скорость клиента. Чего в запросе нет, остаётся как было (Я6б.09): со своей скоростью уходили и срок, и лимит."""
    checks.client_id(pk)
    body = req.json()
    now = store.peek(lambda st: dict((st.get("limits") or {}).get(groups.of(st, pk)) or {}))
    exp = checks.expires(body["expires"]) if "expires" in body else now.get("expires")
    with checks.field("quota_gb"):            # поле «Лимит трафика» подсвечивается (П65)
        quota = checks.quota_gb(body["quota_gb"]) if "quota_gb" in body else now.get("quota")
    period = checks.period(body["period"] if "period" in body else now.get("period"))
    rates = {}
    for k in ("rate_down", "rate_up"):          # поля теперь текстовые: неверное число — ошибка у своего поля
        if k in body:
            with checks.field(k):
                rates[k] = checks.rate(body[k])
    pk = _opened_for(pk, body)
    return {"ok": True, "enabled": apply_limits(pk, exp, quota, period, rates)}


def apply_limits(pk: str, exp: int | None, quota: int | None, period: str, rates: dict | None = None) -> bool:
    """Срок и лимит клиента (из панели и из Telegram). Если клиента отключили по сроку или
    лимиту, а новые значения это снимают, — включает его. True — включили. Отметка «отключила панель» снимается, только когда
    сервер его принял: отказал (перезапускается, лежит) — по ней клиента включит проход (limits.enforce), а без неё он остался бы
    отключённым навсегда, хотя новый лимит записан (Я6б.04)."""
    pk = whose(pk)
    cs = _here(pk)
    now = time.time()
    enable = False

    def fn(st):
        nonlocal enable
        L = st.setdefault("limits", {}).get(pk) or {}
        on = groups.client_on(st, pk) if groups.is_cid(pk) else cs[0]["enabled"]
        if quota != L.get("quota") or period != L.get("period", "month"):
            L["quota_done"] = L["quota_warned"] = None
        ao = L.get("auto_off") or ""
        if not on and ao == "exp" and (exp is None or exp > now):
            enable = True
        if not on and ao.startswith("quota:") and \
                (quota is None or groups.used(st, engine.traffic, pk, period) < quota):
            enable = True
        if enable and ao != "exp":              # лимит теперь считается иначе («за месяц» → «за всё время») — отметка о нём же
            L["auto_off"] = "quota:" + (month_key() if period == "month" else "total")
        L.update(expires=exp, quota=quota, period=period)
        for k, v in (rates or {}).items():      # ограничение скорости: только если пришло
            if v:
                L[k] = v
            else:
                L.pop(k, None)
        st["limits"][pk] = L
        tidy(st)

    def tidy(st, on=False):
        L = st["limits"].get(pk)
        if L and on:
            L["auto_off"] = None
        if L is not None and not any(L.get(k) for k in ("expires", "quota", "auto_off", "rate_down", "rate_up")):
            st["limits"].pop(pk)
    store.mutate(fn)
    try:
        if enable:
            _switch(pk, True)
            store.mutate(lambda st: tidy(st, on=True))
    finally:
        engine.trigger()
    return enable


def _switch(who: str, on: bool) -> None:
    """Включить или отключить клиента (номер — все его устройства) или одно устройство."""
    if groups.is_cid(who):
        if who not in user_errors(lambda: engine.srv.set_enabled_many({who: on})):
            bad("err.not_found", 404)
    elif whose(who) != who:
        user_errors(lambda: engine.srv.set_device(who, on))
    else:
        user_errors(lambda: engine.srv.update_client(who, enabled=on))


@app.post("/api/shares/{pk:path}")
def create_share(req, pk):
    checks.client_id(pk)
    return {"url": ensure_share(pk)}


def ensure_share(pk: str) -> str:
    """Личная ссылка клиента: существующая или новая (у клиента из устройств — одна на все)."""
    pk = whose(pk)
    _here(pk)

    def fn(st):
        sh = st.setdefault("shares", {})
        tok = next((k for k, v in sh.items() if v.get("pk") == pk), None)
        if not tok:
            tok = secrets.token_urlsafe(18)
            sh[tok] = {"pk": pk, "created": time.time()}
        return tok
    return share_url(store.mutate(fn))


@app.post("/api/shares-renew/{pk:path}")   # не «/shares/{pk}/renew»: ключ клиента с «/» — :path
def renew_share(req, pk):
    """«Обновить»: новая личная ссылка и новое приглашение в бота; прежние перестают работать (и чат Telegram,
    подключённый по прежнему приглашению, — тоже: бот сверяет ключ при каждом сообщении)."""
    pk = whose(checks.client_id(pk))
    _here(pk)

    def fn(st):
        sh = {k: v for k, v in st.get("shares", {}).items() if v.get("pk") != pk}
        tok = secrets.token_urlsafe(18)
        sh[tok] = {"pk": pk, "created": time.time()}
        st["shares"] = sh
        return tok
    tok = store.mutate(fn)
    return {"url": share_url(tok), "bot_url": bot_invite(tok)}


@app.delete("/api/shares/{pk:path}")
def delete_share(req, pk):
    pk = whose(pk)

    def fn(st):
        st["shares"] = {k: v for k, v in st.get("shares", {}).items() if v.get("pk") != pk}
    store.mutate(fn)
    return {"ok": True}


def bot_invite(token: str) -> str | None:
    """Приглашение клиента в бота: t.me/<бот>?start=<ключ личной ссылки>. Нет, пока бот для клиентов выключен
    или его имя ещё не известно (бот узнаёт его у Telegram при первом опросе)."""
    from . import telegram          # telegram импортирует этот модуль: здесь — при вызове
    name = telegram.bot.username()
    return f"https://t.me/{name}?start={token}" if name and TOKEN_RE.match(token) else None


def share_pk(token: str) -> str | None:
    """Клиент по ключу личной ссылки — без копии состояния (бот спрашивает это на каждое сообщение клиента)."""
    if not isinstance(token, str) or not TOKEN_RE.match(token):
        return None
    return store.peek(lambda st: (st.get("shares", {}).get(token) or {}).get("pk"))


SHARE_HTML = os.path.join(STATIC, "share.html")
TOKEN_RE = checks.TOKEN_RE


def _share_exists(token: str) -> bool:
    # без копии состояния: адреса /s/… открыты без входа, и чужой запрос не должен стоить панели копии
    # всего state.json (на тысяче клиентов — миллисекунды процессора на каждый)
    return bool(TOKEN_RE.match(token)) and store.peek(lambda st: token in st.get("shares", {}))


def _share_of(token: str) -> tuple[str | None, list[str], set[str], set[str], dict | None]:
    """Клиент личной ссылки: (ключ или номер, ключи его устройств по порядку, у каких есть закрытый ключ, какие отключены отдельно,
    копия его срока и лимита)."""
    if not TOKEN_RE.match(token):
        return None, [], set(), set(), None

    def fn(st):
        pk = (st.get("shares", {}).get(token) or {}).get("pk")
        if not pk:
            return None, [], set(), set(), None
        lim, pks = st.get("limits", {}).get(pk), groups.members(st, pk)
        off = {k for k in pks if st["devices"][k].get("off")} if groups.is_cid(pk) else set()
        return pk, pks, {k for k in pks if k in st.get("keys", {})}, off, dict(lim) if isinstance(lim, dict) else None
    return store.peek(fn)


@app.get("/s/{token}", public=True)
def share_page(req, token):
    """Личная страница. На чужой, устаревший (после «Обновить») или удалённый адрес — та же страница с кодом 404:
    share.js сам пишет «ссылка не действует» на языке человека (раньше тот видел служебный JSON). По ответу не
    отличить, была ли такая ссылка: страница одна на все неверные адреса."""
    with open(SHARE_HTML, "rb") as f:
        return Page(app.versioned(f.read()), status=200 if _share_exists(token) else 404)


@app.get("/s/api/{token}", public=True)
def share_data(req, token):
    # какое устройство показать (клиент из нескольких, #88) — заголовком: ключ в адресе попал бы в журналы прокси перед панелью
    hdr = getattr(req, "headers", None)
    d = share_info(token, device=hdr.get("X-Device") if hdr else None)
    if d is None:
        bad("err.share_gone", 404)
    return d


def share_info(token: str, config: bool = True, device: str | None = None) -> dict | None:
    """То, что видит клиент по своей личной ссылке (и в боте по приглашению): None — ссылки нет. У клиента из устройств состояние и
    трафик — его целиком, devices — все его устройства, а конфиг — выбранного (device — его ключ; нет такого среди его устройств —
    первого включённого): по одному на запрос, а не все сразу. Отключённое отдельно видно, но без конфига."""
    who, pks, have, off, lim = _share_of(token)
    here = {x["public_key"]: x for x in engine.clients if x["public_key"] in pks}
    cs = [here[k] for k in pks if k in here]
    if not cs:
        return None
    proto = lambda x: x.get("proto") or "awg"
    # строка списка — от прошлого опроса: второе устройство появилось только что, и названия в ней ещё нет (Ю3.09)
    plain = lambda x: x.get("device") in (None, x.get("client_name"))
    gives = lambda x: x["public_key"] in have or proto(x) == "socks" and bool(x.get("has_config"))      # есть ли что выдать
    c = here.get(device) or next((x for x in cs if x["enabled"] and gives(x)), None) or next((x for x in cs if x["enabled"]), cs[0])
    pk = c["public_key"]
    has_key = gives(c) and pk not in off
    traf = store.peek(lambda st: groups.view(st, engine.traffic, who)) if groups.is_cid(who) else engine.traffic.view(pk)
    cfg = None
    if has_key and config:
        try:
            cfg = engine.srv.client_config(pk)
            # имя клиента ему не показываем (1.22.0), и адреса сервера в его локальной сети — тоже: это выбор владельца
            for k in ("warn_host", "name", "local_hosts"):
                cfg.pop(k, None)
        except Exception:  # noqa: BLE001
            cfg = None
    many = groups.is_cid(who)
    return {"enabled": store.peek(lambda st: groups.client_on(st, who)) if many else c["enabled"], "now": time.time(),
            # название, равное имени клиента (первое устройство создаётся с ним), — протоколом: имени ему не показываем (1.22.0)
            **({"device": pk, "devices": [{
                "id": x["public_key"], "proto": proto(x), "off": x["public_key"] in off,
                "has_config": gives(x) and x["public_key"] not in off,
                "name": protos.TITLE[proto(x)] if plain(x) else x["device"],
                "handshake": (x.get("live") or {}).get("handshake") or None} for x in cs]} if many else {}),
            "handshake": max((x.get("live") or {}).get("handshake") or 0 for x in cs) or None, "config": cfg,
            # разбивка по выходам — только в панели: на публичной странице она ни к чему
            "traffic": {k: v for k, v in traf.items() if k != "by_out"},
            "limits": limits.view(lim), "has_config": has_key, "proto": proto(c)}


@app.put("/api/clients/{pk:path}")
def put_client(req, pk):
    if not groups.is_cid(pk) and not awgconf.KEY_RE.match(pk) and not (config.DRY_RUN and pk.startswith("DEMO")):
        bad("err.bad_client_key")
    body = req.json()
    pk = _opened_for(pk, body)

    def fn(st):
        # клиента удалили с другого устройства, а окно его осталось открытым: «Сохранить» не должно возвращать его запись
        # (Г29 глубокой проверки 1.23.0) — списки его своих правил считались бы занятыми и не удалялись
        if pk not in st["clients"] and engine.clients and not any(groups.of(st, x["public_key"]) == pk for x in engine.clients):
            bad("err.client_gone", 404)
        old = st["clients"].get(pk) or {}
        before = routing.rule_lists(old.get("rules") if old.get("rules_mode") == "custom" else [])
        c = {**checks.client_policy(st, body, engine.dns_listen(), engine.dns_names_check, old),
             "name": _name_of(st, pk)}
        # отметки лимита правил: только у своего правила клиента с тем же лимитом (копия общего — заново)
        routing.keep_quota_marks(old.get("rules") if old.get("rules_mode") == "custom" else [], c["rules"])
        if c["outbound"] == "inherit" and c["rules_mode"] == "inherit" and not c["note"]:
            st["clients"].pop(pk, None)
        else:
            st["clients"][pk] = c
        # свои правила клиента: список, который из них ушёл и больше нигде не стоит, удаляется (как на «Маршрутизации»)
        return routing.drop_unused_lists(st, before - routing.rule_lists(c["rules"] if c["rules_mode"] == "custom" else []))
    gone, changed = routing.mutate_paths(fn)
    routing.forget_lists(gone)
    engine.trigger()
    return {"ok": True, **routing.reconnect(changed)}


def _name_of(st: dict, who: str) -> str:
    """Имя клиента для его записи («где используется», события): у клиента из устройств — его, у остальных — из файла сервера."""
    return groups.title(st, who) or next((x.get("name") for x in engine.clients if x["public_key"] == who), "") or ""


def set_client_out(pk: str, out: str) -> bool:
    """Выход одного клиента (из Telegram): «как у всех», напрямую, выход или блок — как «Сохранить»
    в окне клиента, но только поле выхода. Правила и заметка не трогаются и не перепроверяются
    (правило могло не пройти проверку имён DNS — и блокировало бы смену выхода чужой ошибкой).
    True — у подключённого клиента путь сменился: его соединения закроются, когда встанут новые
    правила (Engine.note_change)."""
    pk = whose(pk)
    _here(pk)                                           # клиента нет — менять нечего (как put_client_host)

    def fn(st):
        to = checks.outbound(st, out, allow_inherit=True)   # проверка в черновике: отказ — состояние не тронуто
        old = st["clients"].get(pk) or {}
        if to == "inherit" and old.get("rules_mode", "inherit") == "inherit" and not old.get("note"):
            st["clients"].pop(pk, None)                 # «как у всех» без своего и заметки — записи нет (как у put_client)
            return
        st["clients"][pk] = {**clbal.drop(old), "outbound": to, "rules_mode": old.get("rules_mode", "inherit"),
                             "rules": old.get("rules") or [], "note": old.get("note", ""), "name": _name_of(st, pk)}
    _, changed = routing.mutate_paths(fn)               # сброс соединений при смене пути, как у put_client
    engine.trigger()
    return changed


# ------------------------------------------- свои сигнатурные пакеты I1–I5 клиента
def cps_view(entry) -> dict | None:
    if not isinstance(entry, dict) or entry.get("preset") not in (*cps.PRESETS, "custom"):
        return None
    return {"preset": entry["preset"],
            "values": cps.for_client(entry) if entry["preset"] == "custom" else None}


@app.get("/api/cps")
def get_cps(req):
    """Шаблоны и текущие I1–I5 сервера — для выбора маскировки в окне клиента."""
    try:
        sv = engine.srv.server_view()
    except Exception:  # noqa: BLE001  — сервер недоступен: шаблоны всё равно нужны
        sv = {}
    params = sv.get("params") or {}
    return {"presets": cps.catalog(), "server": {k: params.get(k) or "" for k in cps.KEYS},
            "server_match": sv.get("cps_server")}


@app.put("/api/cps/{pk:path}")
def put_client_cps(req, pk):
    """preset: "server" (как на сервере) | имя шаблона | "custom" + values {I1..I5}."""
    if not awgconf.KEY_RE.match(pk) and not (config.DRY_RUN and pk.startswith("DEMO")):
        bad("err.bad_client_key")
    if not any(c["public_key"] == pk for c in engine.clients):
        bad("err.not_found", 404)
    body = req.json()
    entry = checks.cps_entry(body.get("preset"), body.get("values"))

    def fn(st):
        m = st.setdefault("cps", {})
        if entry:
            m[pk] = entry
        else:
            m.pop(pk, None)
    store.mutate(fn)
    return {"ok": True, "cps": cps_view(entry)}


# -------------------------------------------------------------------- users
def _pk(pk: str) -> str:
    return checks.client_key(pk)


def _client_name(v) -> str:
    """Имя клиента из запроса: только строка (true или 5 стали бы именами «True» и «5»)."""
    if v is None:
        return ""
    if not isinstance(v, str):
        bad("err.name_required")
    return v


def _device(body, name=None) -> dict:
    """Одно устройство из запроса — проверено до создания: {"name", "proto", "host", "login", "password", "dial"}. Одна проверка у
    нового клиента (одно устройство — поля прямо в теле; несколько — "devices") и у «+ Добавить устройство»."""
    if not isinstance(body, dict):
        bad("err.bad_value")
    if not _client_name(body.get("name") if name is None else name).strip():
        bad("err.name_required")
    host = _client_host_value(body.get("host"))           # проверка до создания: отказ — без клиента
    # протокол клиента (этап 2.2): "wg" — на сервере обычного WireGuard, "socks" — пользователь входа SOCKS5 (этап 2.4,
    # часть 3б2, С33); нет поля — AmneziaWG, как раньше. Выбор в окне «Новый клиент» — этап 3.2 (Р9, Р28)
    proto = body.get("proto") or "awg"
    if proto not in protos.PROTOS:
        bad("err.bad_value", field="proto")
    if host and host not in engine.srv.host_choices(store.snapshot(), proto):
        bad("err.bad_value", field="host")          # адрес другого протокола: у этого сервера его в выборе нет (С10)
    # свои логин и пароль пользователя SOCKS5 (С28; этап 2.4, часть 4): одна проверка — checks; нет — случайные (Р28)
    login = password = None
    for k in ("login", "password"):
        if body.get(k) is not None and proto != "socks":
            bad("err.bad_value", field=k)
    # сервер звонит клиенту сам (сторона B обратного выхода, этап 3.1, часть 6б; галочка в «Добавить клиента» — этап 3.2): проверка до
    # создания, у пользователя SOCKS5 — нет (это не VPN)
    with checks.field("dial"):
        dial = checks.dial(body.get("dial"), engine.srv.dial_v6_ok())
    if dial and proto not in protos.CONFIGS:
        bad("err.bad_value", field="dial")
    if body.get("login") is not None:
        with checks.field("login"):
            login = checks.socks_login(body["login"])
    if body.get("password") is not None:
        with checks.field("password"):
            password = checks.socks_password(body["password"])
    return {"name": _client_name(body.get("name") if name is None else name), "proto": proto, "host": host, "login": login,
            "password": password, "dial": dial}


READY_SECS = 5.0


def _ready(pk: str) -> None:
    """Новое устройство клиента со своим выходом включает проход, когда встали правила с его адресом (users.add_devices, wait): подождать
    его, чтобы ответ и окно за ним показали устройство работающим. Проход дольше — ответить как есть."""
    engine.trigger()
    till = time.monotonic() + READY_SECS
    while time.monotonic() < till and store.peek(lambda st: ((st.get("devices") or {}).get(pk) or {}).get("wait")):
        time.sleep(0.1)


def _turn_on(body, ps) -> list[str]:
    """«Включить …» под выключенным протоколом («Новый клиент», «+ Добавить устройство», окно устройства; владелец 2026-12-13):
    "turn_on": [протоколы] — включить вместе с этим делом (ServerManager.with_on). Только протоколы ps самого запроса: лишний не
    включается молча. Уже включённый (включили с другого устройства) — не ошибка."""
    on = body.get("turn_on")
    if on is None:
        return []
    if not isinstance(on, list) or any(p not in ps for p in on):
        bad("err.bad_value", field="turn_on")
    return [p for p in protos.PROTOS if p in on]


def _with_on(on: list[str], fn):
    """fn() — при включённых протоколах on. Протокол не включился — отказ у его галочки; отказ самого fn (свой ответ с полем) — как есть."""
    if not on:
        return fn()
    try:
        return engine.srv.with_on(on, fn)
    except (UserError, MsgError) as e:
        bad(e.msg, field="turn_on")


def _create(devs: list[dict], title: str | None = None, to: str | None = None) -> list[dict]:
    """Создать устройства (все или ни одного) и записать их адрес сервера и звонок. → по одному ответу на устройство."""
    try:
        pks = engine.srv.add_devices([{k: d[k] for k in ("name", "proto", "login", "password")} for d in devs], title, to)
    except (UserError, MsgError) as e:
        # отказ самого сервера — техническая строка, а не Msg: своего key у неё нет
        taken = getattr(e.msg, "key", None) == "err.socks_login_taken"
        n = max((i for i, d in enumerate(devs) if taken and d["login"] == e.msg.p.get("login")), default=0)
        bad(e.msg, field=(f"device_login_{n}" if title else "login") if taken else None)
    if hosts := {pk: d["host"] for pk, d in zip(pks, devs) if d["host"]}:
        store.mutate(lambda st: st.setdefault("chost", {}).update(hosts))
    for pk, d in zip(pks, devs):
        if d["dial"]:
            _dial_now(pk, d["dial"])
    engine.trigger()
    out = []
    for pk, d in zip(pks, devs):
        got = {}
        if d["proto"] == "socks":
            # логин и пароль — в ответе (окно берёт их из GET …/config): адрес, порт, логин, пароль, ссылки
            cfg = user_errors(lambda pk=pk: engine.srv.client_config(pk))
            got = {k: cfg.get(k) for k in ("server", "port", "login", "password", "link", "url")}
        out.append({"public_key": pk, **got})
    return out


@app.post("/api/users")
def add_user(req):
    """Новый клиент: {"name", "proto"?, "host"?, "dial"?, "login"?, "password"?} — с одним устройством; "devices": [{"name", "proto", …}] —
    с несколькими (#88): name — имя клиента, у каждого устройства — свои. Одно в списке — обычный клиент с именем клиента. "turn_on" —
    какие выключенные протоколы включить вместе с этим (_turn_on): не включился — и клиента нет; без него — клиент в файле сервера."""
    body = req.json()
    ds = body.get("devices")
    if ds is None:
        d = _device(body)
        return _with_on(_turn_on(body, [d["proto"]]), lambda: _create([d]))[0]
    if not isinstance(ds, list) or not 1 <= len(ds) <= groups.DEVICES_MAX:
        bad("err.bad_value", field="devices")
    title = _client_name(body.get("name")).strip()
    if not title:
        bad("err.name_required")
    if len(ds) == 1:
        d = _device(ds[0], title)
        return _with_on(_turn_on(body, [d["proto"]]), lambda: _create([d]))[0]
    devs = []
    for i, d in enumerate(ds):
        try:
            devs.append(_device(d))
        except HTTPError as e:                  # поле и номер строки — как у правил (rule_dns_0)
            e.field = f"device_{e.field or 'name'}_{i}"
            raise
    made = _with_on(_turn_on(body, [d["proto"] for d in devs]), lambda: _create(devs, title[:users.NAME_MAX]))
    return {"public_key": made[0]["public_key"], "client": whose(made[0]["public_key"]), "devices": made}


@app.post("/api/devices/{who:path}")
def add_device(req, who):
    """Ещё одно устройство клиента who (номер или ключ): {"name", "proto", …} — новое; {"from": ключ} — «Из клиентов»: клиент с одним
    устройством становится его устройством (ключ, адрес и конфиг — прежние, личная ссылка — прочь)."""
    checks.client_id(who)
    body = req.json()
    if body.get("from") is None:
        d = _device(body)
        got = _with_on(_turn_on(body, [d["proto"]]), lambda: _create([d], to=whose(who)))[0]
        _ready(got["public_key"])
        return {**got, "client": whose(got["public_key"])}
    pk = _pk(body["from"])
    st = store.snapshot()
    own = routing.rule_lists(groups.rec(st, pk).get("rules") if groups.rec(st, pk).get("rules_mode") == "custom" else [])
    res = {}

    def mutate(fn):
        _, res["changed"] = routing.mutate_paths(fn)
    user_errors(lambda: engine.srv.join(st, whose(who), pk, mutate))
    if own:                 # свои правила ушли вместе с клиентом: списки, которые больше нигде не стоят, — тоже
        routing.forget_lists(store.mutate(lambda s: routing.drop_unused_lists(s, own)))
    engine.trigger()
    return {"public_key": pk, "client": whose(pk), **routing.reconnect(res.get("changed", False))}


@app.post("/api/devices-detach/{pk:path}")      # не «/devices/{pk}/detach»: ключ с «/» — :path
def detach_device(req, pk):
    """«Отделить»: устройство — отдельным клиентом с копией выхода, правил, срока, лимита и скорости; конфиг прежний."""
    _pk(pk)
    _ready(pk)                                  # только что добавленное: отделённое раньше правил так и осталось бы отключённым
    user_errors(lambda: engine.srv.detach(pk, store.mutate))
    engine.trigger()
    return {"public_key": pk}


@app.put("/api/device-proto/{pk:path}")
def device_proto(req, pk):
    """Другой протокол устройства или клиента с одним устройством: {"proto"} — новый ключ и новый конфиг (ServerManager.change_proto)."""
    key = _pk(pk)
    body = req.json()
    proto = body.get("proto") if isinstance(body, dict) else None
    if proto not in protos.PROTOS:
        bad("err.bad_value", field="proto")
    dial = store.peek(lambda st: (st.get("dial") or {}).get(key)) or ""
    new = _with_on(_turn_on(body, [proto]), lambda: user_errors(lambda: engine.srv.change_proto(key, proto)))
    if dial and new != key and proto in protos.CONFIGS:
        _dial_now(new, dial)                    # сервер звонит на адрес самого устройства — он прежний
    _ready(new)
    return {"public_key": new, "client": whose(new)}


@app.post("/api/socks-password/{pk:path}")    # не «/users/{pk}/password»: номер пользователя с «/» — :path
def socks_password(req, pk):
    """«Новый пароль» пользователя SOCKS5 (этап 2.4, часть 3б2; кнопка в окне клиента — этап 3.2, часть 5): прежний перестаёт работать сразу —
    программа входа обрывает соединения только его. Тело {"password": …} — свой (С28, часть 4), без него — случайный.
    → {"login", "password"}."""
    key = _pk(pk)
    body = req.json()
    pw = None
    if isinstance(body, dict) and body.get("password") is not None:
        with checks.field("password"):
            pw = checks.socks_password(body["password"])
    return user_errors(lambda: engine.srv.socks_password(key, pw))


@app.put("/api/socks-host/{pk:path}")
def socks_host(req, pk):
    """«Адрес в ссылке» пользователя SOCKS5 (Р28; этап 3.2, часть 5): {"host"} — какой из адресов сервера в локальной сети стоит в его ссылке,
    пока в «Принимать подключения» одна «Из локальной сети» (socksbox.local_hosts). Первый (127.0.0.1) — и так: записи нет."""
    from .. import socksbox
    key = _pk(pk)
    body = req.json()
    if not any(c["public_key"] == key and c.get("proto") == "socks" for c in engine.clients):
        bad("err.not_found", 404)
    here = socksbox.local_hosts()
    with checks.field("host"):
        host = checks.link_host(body.get("host") if isinstance(body, dict) else None, here)

    def fn(st):
        m = {**(st.get("lhost") or {}), key: host}
        if host == here[0]:
            del m[key]
        st.pop("lhost", None)
        if m:
            st["lhost"] = m
    store.mutate(fn)
    return {"ok": True, "host": host}


@app.put("/api/socks-login/{pk:path}")
def socks_login(req, pk):
    """Свой логин пользователя SOCKS5 (С28; поля «Логин» и «Новый пароль» в окне устройства — этап 3.2, часть 6): латиница, цифры, «.», «_», «-», до
    32 знаков, у двух — не одинаковый. Соединения с прежним логином обрываются. С «password» — и свой пароль, одной записью: отказан один —
    не сменилось ничего. → {"login", "password"}."""
    key = _pk(pk)
    body = req.json()
    body = body if isinstance(body, dict) else {}
    pw = None
    with checks.field("login"):
        login = checks.socks_login(body.get("login"))
    if body.get("password") is not None:
        with checks.field("password"):
            pw = checks.socks_password(body["password"])
    try:
        return engine.srv.socks_login(key, login, pw)
    except (UserError, MsgError) as e:
        bad(e.msg, field="login" if getattr(e.msg, "key", None) == "err.socks_login_taken" else None)


def _client_host_value(value, proto: str | None = None) -> str:
    """Свой адрес сервера в конфиге клиента: пусто — как у всех, иначе один из адресов его протокола (host_choices,
    #37; у каждого протокола свои, С10). proto None — любого протокола (протокол ещё не проверен)."""
    if value is None or value == "":
        return ""
    st = store.snapshot()
    return checks.client_host(value, engine.srv.host_choices(st, proto) if proto else engine.srv.all_host_choices(st))


@app.put("/api/hosts/{pk:path}")
def put_client_host(req, pk):
    """host: "" — как у всех, иначе адрес из «Сервер → Дополнительные адреса» (или основной)."""
    _pk(pk)
    c = next((c for c in engine.clients if c["public_key"] == pk), None)
    if c is None:
        bad("err.not_found", 404)
    host = _client_host_value(req.json().get("host"), c.get("proto") or "awg")

    def fn(st):
        m = st.setdefault("chost", {})
        if host:
            m[pk] = host
        else:
            m.pop(pk, None)
    store.mutate(fn)
    return {"ok": True, "host": host or None}


@app.put("/api/dial/{pk:path}")
def put_dial(req, pk):
    """Сервер сам звонит клиенту (сторона B обратного выхода, PR #71; этап 3.1, часть 6б; галочка и поле в окне клиента — этап 3.2):
    {"dial": "IP или имя и порт"} — в конфиге его сервера Endpoint и PersistentKeepalive = 25 без перезапуска, а в конфиге клиента —
    ListenPort и нет Endpoint (клиенту нужен новый конфиг); "" — снять. Только клиент AmneziaWG и WireGuard."""
    _pk(pk)
    c = next((c for c in engine.clients if c["public_key"] == pk), None)
    if c is None:
        bad("err.not_found", 404)
    body = req.json()
    with checks.field("dial"):
        dial = checks.dial(body.get("dial") if isinstance(body, dict) else None, engine.srv.dial_v6_ok())
        if (c.get("proto") or "awg") not in protos.CONFIGS and dial:
            bad("err.bad_value")
    _dial_now(pk, dial)
    return {"ok": True, "dial": dial or None}


def _dial_now(pk: str, dial: str) -> None:
    """Запись и сразу — конфиг сервера (адрес — сразу, имя — когда разберётся: проход по ответу). Снятое — "" до прохода, который уберёт
    строки панели из конфига (ServerManager.sync_dials)."""
    def fn(st):
        m = st.setdefault("dial", {})
        if dial:
            m[pk] = dial
        elif m.get(pk):
            m[pk] = ""
    store.mutate(fn)
    try:
        engine.srv.sync_dials(store.snapshot())
    except Exception:  # noqa: BLE001 — не вышло сейчас (сервер перезапускается) — сделает проход
        pass
    engine.trigger()


@app.put("/api/users/{pk:path}")
def edit_user(req, pk):
    """Имя и «включён»: у номера клиента из устройств — его целиком, у ключа устройства — только этого устройства."""
    body = req.json()
    checks.client_id(pk)
    if body.get("name") is not None:
        name = _client_name(body["name"])
        user_errors(lambda: engine.srv.rename(pk, name))

        def keep(st):           # и в записи его пути: оттуда имя берут «где используется» и вопросы об адресах (Ч5.02)
            if pk in st["clients"]:
                st["clients"][pk]["name"] = name
        if store.peek(lambda st: pk in st["clients"]):
            store.mutate(keep)
    if body.get("enabled") is not None:
        set_client_enabled(pk, checks.flag(body["enabled"]))
    engine.trigger()
    return {"ok": True}


def set_client_enabled(pk: str, on: bool) -> None:
    """Включить или выключить клиента вручную (из панели и из Telegram); ключ устройства — только его."""
    _switch(pk, on)

    # включили или выключили вручную — автоматическое отключение больше не наше. Отдельно отключённое устройство клиента, которого
    # отключила панель, — не о нём
    def fn(st):
        who = groups.of(st, pk)
        L = st.get("limits", {}).get(who) if on or who == pk else None
        if L and L.get("auto_off"):
            L["auto_off"] = None
    store.mutate(fn)
    engine.trigger()


@app.delete("/api/users/{pk:path}")
def del_user(req, pk):
    delete_user(pk)
    return {"ok": True}


def delete_user(pk: str) -> None:
    """Удаление клиента: из панели и из бота. Списки его своих правил, которые больше нигде не стоят, — вместе с ним
    (иначе они скачивались бы и слали ошибки, а удалить их в панели негде; П55)."""
    key = checks.client_id(pk)
    c = groups.rec(store.snapshot(), key)       # у клиента осталось другое устройство — правила и списки при нём, прочь не пойдут
    own = routing.rule_lists(c.get("rules") if c.get("rules_mode") == "custom" else [])
    user_errors(lambda: engine.srv.delete_client(key))
    if own:
        routing.forget_lists(store.mutate(lambda st: routing.drop_unused_lists(st, own)))
    engine.traffic.forget(pk)
    engine.trigger()


@app.get("/api/rule-traffic/{pk:path}")
def rule_traffic(req, pk):
    """Трафик клиента по правилам за этот месяц (окно клиента → «Маршрут», 1.24.0): {id правила | "_d": [rx, tx]}."""
    who = whose(pk)
    own, pks, rules = store.peek(lambda st: (groups.rec(st, who).get("rules_mode") == "custom", groups.members(st, who),
                                             groups.rules_used(st, engine.traffic, who)))
    # выход клиента в каждом правиле с балансировкой (окно клиента: «сейчас: …»): у всех его устройств один; правило «только для …» знает
    # не все
    assign = {g.split("|", 1)[1] if "|" in g else g: uid for g, p in (engine.rbal_plan or {}).items()
              if (g.startswith(who + "|") if own else "|" not in g) and (uid := next((p[x] for x in (pk, *pks) if x in p), None))}
    return {"state": engine.racct_state, "rules": rules, "assign": assign}


@app.get("/api/users/{pk:path}/config")
def user_config(req, pk):
    return user_errors(lambda: engine.srv.client_config(_pk(pk)))

"""Клиенты: создание и правка, куда они идут, срок и лимит, маскировка I1–I5, свой адрес сервера и
личная ссылка (страница /s/… без входа)."""
from __future__ import annotations

import os
import secrets
import time

from .. import (awgconf, checks, config, cps, limits, protos)
from ..checks import bad
from ..panel import (STATIC, app, engine, share_url, store, user_errors)
from ..i18n import MsgError
from ..users import UserError
from ..web import Page
from . import routing

# ----------------------------------------------- срок и лимит трафика клиента
@app.put("/api/limits/{pk:path}")
def put_limits(req, pk):
    _pk(pk)
    body = req.json()
    exp = checks.expires(body.get("expires"))
    with checks.field("quota_gb"):            # поле «Лимит трафика» подсвечивается (П65)
        quota = checks.quota_gb(body.get("quota_gb"))
    period = checks.period(body.get("period"))
    rates = {}
    for k in ("rate_down", "rate_up"):          # поля теперь текстовые: неверное число — ошибка у своего поля
        if k in body:
            with checks.field(k):
                rates[k] = checks.rate(body[k])
    return {"ok": True, "enabled": apply_limits(pk, exp, quota, period, rates)}


def apply_limits(pk: str, exp: int | None, quota: int | None, period: str, rates: dict | None = None) -> bool:
    """Срок и лимит клиента (из панели и из Telegram). Если клиента отключили по сроку или
    лимиту, а новые значения это снимают, — включает его. True — включили."""
    c = next((x for x in engine.clients if x["public_key"] == pk), None)
    if not c:
        bad("err.not_found", 404)
    now = time.time()
    enable = False

    def fn(st):
        nonlocal enable
        L = st.setdefault("limits", {}).get(pk) or {}
        if quota != L.get("quota") or period != L.get("period", "month"):
            L["quota_done"] = L["quota_warned"] = None
        ao = L.get("auto_off") or ""
        if not c["enabled"] and ao == "exp" and (exp is None or exp > now):
            enable = True
        if not c["enabled"] and ao.startswith("quota:") and \
                (quota is None or engine.traffic.used(pk, period) < quota):
            enable = True
        if enable:
            L["auto_off"] = None
        L.update(expires=exp, quota=quota, period=period)
        for k, v in (rates or {}).items():      # ограничение скорости: только если пришло
            if v:
                L[k] = v
            else:
                L.pop(k, None)
        if exp is None and quota is None and not L.get("auto_off") and not L.get("rate_down") \
                and not L.get("rate_up"):
            st["limits"].pop(pk, None)
        else:
            st["limits"][pk] = L
    store.mutate(fn)
    if enable:
        user_errors(lambda: engine.srv.update_client(pk, enabled=True))
    engine.trigger()
    return enable


@app.post("/api/shares/{pk:path}")
def create_share(req, pk):
    _pk(pk)
    return {"url": ensure_share(pk)}


def ensure_share(pk: str) -> str:
    """Личная ссылка клиента: существующая или новая."""
    if not any(c["public_key"] == pk for c in engine.clients):
        bad("err.not_found", 404)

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
    _pk(pk)
    if not any(c["public_key"] == pk for c in engine.clients):
        bad("err.not_found", 404)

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


def _share_of(token: str) -> tuple[str | None, bool, dict | None]:
    """Клиент личной ссылки: (ключ, есть ли его закрытый ключ, копия его срока и лимита)."""
    if not TOKEN_RE.match(token):
        return None, False, None

    def fn(st):
        pk = (st.get("shares", {}).get(token) or {}).get("pk")
        lim = st.get("limits", {}).get(pk) if pk else None
        return pk, bool(pk) and pk in st.get("keys", {}), dict(lim) if isinstance(lim, dict) else None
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
    d = share_info(token)
    if d is None:
        bad("err.share_gone", 404)
    return d


def share_info(token: str, config: bool = True) -> dict | None:
    """То, что видит клиент по своей личной ссылке (и в боте по приглашению): None — ссылки нет."""
    spk, has_key, lim = _share_of(token)
    c = next((x for x in engine.clients if x["public_key"] == spk), None) if spk else None
    if not c:
        return None
    pk = c["public_key"]
    cfg = None
    if has_key and config:
        try:
            cfg = engine.srv.client_config(pk)
            cfg.pop("warn_host", None)
            cfg.pop("name", None)                  # имя клиента ему не показываем (1.22.0)
        except Exception:  # noqa: BLE001
            cfg = None
    live = c.get("live") or {}
    return {"enabled": c["enabled"], "now": time.time(),
            "handshake": live.get("handshake") or None, "config": cfg,
            # разбивка по выходам — только в панели: на публичной странице она ни к чему
            "traffic": {k: v for k, v in engine.traffic.view(pk).items() if k != "by_out"},
            "limits": limits.view(lim), "has_config": has_key}


@app.put("/api/clients/{pk:path}")
def put_client(req, pk):
    if not awgconf.KEY_RE.match(pk) and not (config.DRY_RUN and pk.startswith("DEMO")):
        bad("err.bad_client_key")
    body = req.json()

    def fn(st):
        # клиента удалили с другого устройства, а окно его осталось открытым: «Сохранить» не должно возвращать его запись
        # (Г29 глубокой проверки 1.23.0) — списки его своих правил считались бы занятыми и не удалялись
        if pk not in st["clients"] and engine.clients and not any(x["public_key"] == pk for x in engine.clients):
            bad("err.client_gone", 404)
        old = st["clients"].get(pk) or {}
        before = routing.rule_lists(old.get("rules") if old.get("rules_mode") == "custom" else [])
        c = {**checks.client_policy(st, body, engine.dns_listen(), engine.dns_names_check),
             "name": next((x.get("name") for x in engine.clients if x["public_key"] == pk), "")}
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


def set_client_out(pk: str, out: str) -> bool:
    """Выход одного клиента (из Telegram): «как у всех», напрямую, выход или блок — как «Сохранить»
    в окне клиента, но только поле выхода. Правила и заметка не трогаются и не перепроверяются
    (правило могло не пройти проверку имён DNS — и блокировало бы смену выхода чужой ошибкой).
    True — у подключённого клиента путь сменился: его соединения закроются, когда встанут новые
    правила (Engine.note_change)."""
    if not any(c["public_key"] == pk for c in engine.clients):
        bad("err.not_found", 404)                       # клиента нет — менять нечего (как put_client_host)

    def fn(st):
        to = checks.outbound(st, out, allow_inherit=True)   # проверка в черновике: отказ — состояние не тронуто
        old = st["clients"].get(pk) or {}
        if to == "inherit" and old.get("rules_mode", "inherit") == "inherit" and not old.get("note"):
            st["clients"].pop(pk, None)                 # «как у всех» без своего и заметки — записи нет (как у put_client)
            return
        st["clients"][pk] = {**old, "outbound": to, "rules_mode": old.get("rules_mode", "inherit"),
                             "rules": old.get("rules") or [], "note": old.get("note", ""),
                             "name": next((x.get("name") for x in engine.clients
                                           if x["public_key"] == pk), "")}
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


@app.post("/api/users")
def add_user(req):
    body = req.json()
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
    try:
        pk = engine.srv.add_client(_client_name(body.get("name")), proto, login, password)
    except (UserError, MsgError) as e:
        # отказ самого сервера — техническая строка, а не Msg: своего key у неё нет
        bad(e.msg, field="login" if getattr(e.msg, "key", None) == "err.socks_login_taken" else None)
    if host:
        store.mutate(lambda st: st.setdefault("chost", {}).__setitem__(pk, host))
    if dial:
        _dial_now(pk, dial)
    engine.trigger()
    if proto == "socks":
        # логин и пароль — в ответе (окно клиента SOCKS5 с ними — этап 3.2): адрес, порт, логин, пароль, ссылки
        got = user_errors(lambda: engine.srv.client_config(pk))
        return {"public_key": pk, **{k: got.get(k) for k in ("server", "port", "login", "password", "link", "url")}}
    return {"public_key": pk}


@app.post("/api/socks-password/{pk:path}")    # не «/users/{pk}/password»: номер пользователя с «/» — :path
def socks_password(req, pk):
    """«Новый пароль» пользователя SOCKS5 (этап 2.4, часть 3б2; кнопка — этап 3.2): прежний перестаёт работать сразу —
    программа входа обрывает соединения только его. Тело {"password": …} — свой (С28, часть 4), без него — случайный.
    → {"login", "password"}."""
    key = _pk(pk)
    body = req.json()
    pw = None
    if isinstance(body, dict) and body.get("password") is not None:
        with checks.field("password"):
            pw = checks.socks_password(body["password"])
    return user_errors(lambda: engine.srv.socks_password(key, pw))


@app.put("/api/socks-login/{pk:path}")
def socks_login(req, pk):
    """Свой логин пользователя SOCKS5 (С28; поле в «Управлении» окна клиента — этап 3.2): латиница, цифры, «.», «_», «-», до
    32 знаков, у двух — не одинаковый. Соединения с прежним логином обрываются. → {"login", "password"}."""
    key = _pk(pk)
    body = req.json()
    with checks.field("login"):
        login = checks.socks_login(body.get("login") if isinstance(body, dict) else None)
    try:
        return engine.srv.socks_login(key, login)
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
    body = req.json()
    _pk(pk)
    if body.get("name") is not None:
        name = _client_name(body["name"])
        user_errors(lambda: engine.srv.update_client(pk, name=name))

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
    """Включить или выключить клиента вручную (из панели и из Telegram)."""
    user_errors(lambda: engine.srv.update_client(pk, enabled=on))

    # включили или выключили вручную — автоматическое отключение больше не наше
    def fn(st):
        L = st.get("limits", {}).get(pk)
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
    key = _pk(pk)
    c = store.snapshot()["clients"].get(key) or {}
    own = routing.rule_lists(c.get("rules") if c.get("rules_mode") == "custom" else [])
    user_errors(lambda: engine.srv.delete_client(key))
    if own:
        routing.forget_lists(store.mutate(lambda st: routing.drop_unused_lists(st, own)))
    engine.traffic.forget(pk)
    engine.trigger()


@app.get("/api/rule-traffic/{pk:path}")
def rule_traffic(req, pk):
    """Трафик клиента по правилам за этот месяц (окно клиента → «Маршрут», 1.24.0): {id правила | "_d": [rx, tx]}."""
    own = store.peek(lambda st: (st["clients"].get(pk) or {}).get("rules_mode") == "custom")
    plan = engine.rbal_plan or {}
    # выход клиента в каждом правиле с балансировкой (окно клиента: «сейчас: …»)
    assign = {g.split("|", 1)[1] if "|" in g else g: p[pk] for g, p in plan.items()
              if pk in p and (g.startswith(pk + "|") if own else "|" not in g)}
    return {"state": engine.racct_state, "rules": engine.traffic.client_rules(pk), "assign": assign}


@app.get("/api/users/{pk:path}/config")
def user_config(req, pk):
    return user_errors(lambda: engine.srv.client_config(_pk(pk)))

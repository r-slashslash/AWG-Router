"""Резервная копия: скачать, отправить в Telegram по расписанию, расшифровать и восстановить. Поля копии
проверяют те же функции, что ввод в панели (checks.py)."""
from __future__ import annotations

import base64
import binascii
import ipaddress
import copy
import errno
import json
import logging
import os
import re
import subprocess
import threading
import time

from .. import (awgconf, awgserver, checks, clbal, cps, dnsaddr, groups, inaddr, notify, protos, revexit, routernet, socksbox, srcaddr,
                system, users, wginput)
from .. import store as store_mod
from ..checks import bad
from ..i18n import Msg, msg_of, to_json
from ..panel import (app, engine, notifier, store)
from ..store import DEFAULT_STATE, Store
from ..version import VERSION
from ..web import HTTPError
from . import routing

log = logging.getLogger("awgr")
# ------------------------------------------------------- резервная копия
BACKUP_FORMAT = "awg-router-backup"
SERVER_FILES = ("clientsTable", "wireguard_psk.key", "wireguard_server_public_key.key")


@app.get("/api/backup")
def get_backup(req):
    return make_backup()


@app.post("/api/backup/encrypted")
def get_backup_encrypted(req):
    """«Скачать копию» с паролем: тот же JSON, зашифрованный так же, как копии в Telegram
    (openssl, открывается «Восстановить из файла» с этим паролем)."""
    pw = str(req.json().get("password") or "")
    if not 8 <= len(pw) <= 128:
        bad("err.backup_pw")
    b = make_backup()
    data = json.dumps(b, ensure_ascii=False, indent=1).encode()
    return {"data": base64.b64encode(notify.encrypt(data, pw)).decode(), "host": b.get("host") or ""}


def make_backup() -> dict:
    st = store.snapshot(texts=True)          # тексты ручных списков — в самой копии, как до 1.21.0
    srv = None
    t = users.server_of(engine.target)       # сервер AmneziaWG (в режиме контейнера — вход, 1.27.0)
    if t and t.exists:
        files = {}
        with engine.lock:
            for name in (os.path.basename(t.conf_path),) + SERVER_FILES:
                text = t.read_file(f"{t.dir}/{name}")
                if text is not None:
                    files[name] = text
        # выключенный AmneziaWG (этап 2.3, часть 1б) — тем, чем он был бы включённым: копию принимает такой же сервер
        srv = {"kind": getattr(t, "base_kind", t.kind), "conf": os.path.basename(t.conf_path), "files": files}
    # сервер WireGuard (1.27.0, этап 2.3, С16) и вход SOCKS5 (этап 2.4, часть 4в, С32) — своими разделами рядом с server:
    # прежние выпуски их не знают и не трогают
    return {"format": BACKUP_FORMAT, "version": 1, "panel_version": VERSION, "created": time.time(),
            "host": engine.srv.public_host(st), "state": st, "traffic": engine.traffic.export(),
            "server": srv, "server_wg": wg_section(), "server_socks": socks_section()}


WG_FILES = ("clientsTable",)            # кроме конфига: имена клиентов (ключей сервера отдельными файлами у WireGuard нет)


def wg_section() -> dict | None:
    """Сервер WireGuard для копии (1.27.0, этап 2.3, С16): где он есть — режим контейнера (вход) и режим хоста (служба). В
    демо его нет — None: копия без него, восстановление его не трогает."""
    if getattr(engine.target, "kind", None) not in ("router", "host"):
        return None
    hd = wginput.host_dir()
    return wg_files(hd) if hd else None


def wg_files(hd: str) -> dict | None:
    """Файлы сервера WireGuard из его папки на диске хоста: конфиг (ключ сервера, порт, подсеть, клиенты) и имена клиентов —
    при любом состоянии его контейнера или службы (у выключенного и остановленного тоже: они на диске всегда). Конфига нет
    (сервер ещё не создан) — None."""
    w = wginput.files(hd)
    name = os.path.basename(w.conf_path)
    files = {}
    with engine.lock:
        for n in (name,) + WG_FILES:
            text = w.read_file(f"{w.dir}/{n}")
            if text is not None:
                files[n] = text
    return {"conf": name, "files": files} if name in files else None


def socks_section() -> dict | None:
    """Вход SOCKS5 для копии (этап 2.4, часть 4в; С32): файл панели (подсеть, порт, пользователи — с логинами и паролями) и
    имена с диска — где вход бывает (режим контейнера и хоста), и у выключенного. Демо или вход ещё не включали — None:
    копия без него, восстановление его не трогает."""
    if getattr(engine.target, "kind", None) not in ("router", "host"):
        return None
    hd = socksbox.host_dir()
    if not hd:
        return None
    with engine.lock:
        return socksbox.backup_files(hd)


def send_backup(c: dict) -> None:
    """Копия в Telegram: тот же JSON, что «Скачать копию»; с паролем — зашифрованный openssl."""
    b = make_backup()
    data = json.dumps(b, ensure_ascii=False, indent=1).encode()
    host = re.sub(r"[^\w.-]+", "_", str(b.get("host") or "server"))
    name = f"awg-router-backup-{host}-{time.strftime('%Y-%m-%d')}.json"
    key = "backup"
    if c.get("backup_pw"):
        data, name, key = notify.encrypt(data, c["backup_pw"]), name + ".enc", "backup_enc"
    notify.send_document(c["token"], c["chat_id"], name, data,
                         notify.render(c["lang"], key, notifier.host_fn(store.snapshot())), c.get("via", "direct"))


_backup_try = 0.0


def backup_tick(now: float | None = None) -> bool:
    """Плановая копия, если пора. Неудача — повтор не раньше чем через час. True — отправлено."""
    global _backup_try
    now = time.time() if now is None else now
    c = notify.cfg_of(store.snapshot())
    period = notify.BACKUP_PERIODS.get(c["backup"], 0)
    if not (period and c["enabled"] and c["token"] and c["chat_id"]):
        return False
    # запас 10 минут: проверка раз в 15 минут не должна сдвигать расписание на сутки вперёд
    last = c.get("backup_last")
    if (last and now - last < period - 600) or now - _backup_try < 3600:
        return False
    _backup_try = now
    err = None
    try:
        send_backup(c)
    except Exception as e:  # noqa: BLE001
        err = to_json(msg_of(e))       # Msg — в виде {"$t": …}: переведёт браузер
        log.warning("telegram backup: %s", e)
    store.mutate(lambda st: st["settings"].setdefault("telegram", notify.defaults()).update(
        {"backup_error": err} if err else {"backup_last": now, "backup_error": None}))
    return err is None


def backup_loop() -> None:
    engine.stop_ev.wait(120)
    while not engine.stop_ev.is_set():
        try:
            backup_tick()
        except Exception:  # noqa: BLE001
            log.exception("backup")
        engine.stop_ev.wait(900)


# Копия больше обычного предела запроса (web.MAX_BODY, 4 МБ): тысяча клиентов с историей трафика или большие ручные
# списки — 4–5 МБ, а зашифрованная в base64 ещё на треть больше. Только эти два адреса и только после входа
BACKUP_BODY = 24 * 1024 * 1024


@app.post("/api/backup/decrypt")
def decrypt_backup(req):
    """Зашифрованная копия из Telegram → JSON для обычного восстановления."""
    body = req.json(BACKUP_BODY)
    try:
        data = base64.b64decode(str(body.get("data") or ""), validate=True)
    except (ValueError, binascii.Error):
        bad("err.backup_format")
    if not data.startswith(notify.ENC_MAGIC):
        bad("err.backup_format")
    plain = notify.decrypt(data, str(body.get("password") or ""))
    try:
        b = json.loads(plain) if plain is not None else None
    except (ValueError, RecursionError):
        b = None
    if not isinstance(b, dict):
        bad("err.backup_password")
    return {"backup": b}


# свои у каждого сервера: адрес панели, входящие адреса (адрес в конфигах и дополнительные), исходящие адреса (1.25.0:
# дополнительные, основной, с какого выходит сам сервер) и название — из копии не берутся (restore_state)
# и свои порты дополнительных входящих адресов (этап 4, inaddr.KEY): порты — у адресов этой машины
OWN_SETTINGS = ("public_host", "client_host", "extra_hosts", inaddr.KEY, "out_hosts", "out_main", "own_src", "panel_name")


def _peers(*confs) -> set[str]:
    """Ключи клиентов в конфигах серверов."""
    return {p.public_key for sc in confs if sc is not None for p in sc.peers}


def known_keys(b: dict, new: dict) -> set[str]:
    """Клиенты, о которых копия знает: записаны в её настройках или в её файлах серверов — и без галочки «Также восстановить
    сервер». У клиента «как у всех» в настройках может не быть ничего."""
    out = {pk for k in PER_KEY for pk in new.get(k) or {}} | {s.get("pk") for s in (new.get("shares") or {}).values()}
    for k in ("server", "server_wg", "server_socks"):
        files = (b.get(k) or {}).get("files") if isinstance(b.get(k), dict) else None
        for text in (files.values() if isinstance(files, dict) else ()):
            out |= set(re.findall(r"[A-Za-z0-9+/]{43}=", text)) if isinstance(text, str) else set()
    return out


PER_KEY = ("clients", "limits", "devices", "keys", "cps", "chost", "lhost", "dial")     # записи состояния по ключу клиента


def keep_newer(old: dict, new: dict, known: set, gone=frozenset()) -> dict:
    """Кого копия не знает, остаётся каким был (Ю1.10, владелец 2026-12-25): клиент появился после неё — или сменил протокол, и ключ у
    него другой. Без этого он становился «как у всех» — у «Блокировать» появлялся интернет. Устройство клиента, который в копии есть,
    остаётся его устройством, с настройками из копии; отдельный клиент — со своими: выход, правила, лимит. Выхода или списка его
    правил в копии нет — «Блокировать». gone — клиенты серверов, чьи файлы тоже из копии: их больше нет. Всё — в new.
    → {"keys": чей трафик остаётся, "names", "block": [кого назвать]}"""
    devs, gs = old.get("devices") or {}, old.get("groups") or {}
    shares = old.get("shares") or {}
    fresh = {pk for k in PER_KEY for pk in old.get(k) or {} if not groups.is_cid(pk)} | \
        {s["pk"] for s in shares.values() if not groups.is_cid(s.get("pk"))}
    fresh -= known | set(gone)
    got = {"keys": set(fresh), "names": [], "block": []}
    rows = {c["public_key"]: c.get("name") for c in engine.clients}

    def own(src: str, dst: str, name: str) -> None:
        """Выход, правила, срок и лимит: src прежнего состояния → dst нового."""
        if cp := (old.get("clients") or {}).get(src):
            rest = {"name": str(cp.get("name") or name)[:60]}
            try:
                new["clients"][dst] = {**checks.client_policy(new, cp), **rest}
            except HTTPError:
                new["clients"][dst] = {"outbound": "block", "rules_mode": "inherit", "rules": [], "note": cp.get("note") or "", **rest}
                if src in rows or groups.is_cid(src):
                    got["block"].append(name)
        if L := (old.get("limits") or {}).get(src):
            new["limits"][dst] = copy.deepcopy(L)

    for cid, pks in groups.by_client(old).items():
        mine = [pk for pk in pks if pk in fresh]
        if not mine:
            continue
        there = [pk for pk in pks if pk not in fresh and pk not in gone]
        home, title = cid, gs[cid]["name"]
        if cid not in (new.get("groups") or {}):
            alone = [pk for pk in there if pk not in (new.get("devices") or {})]
            if not there:                   # клиента целиком завели после копии
                new.setdefault("groups", {})[cid] = copy.deepcopy(gs[cid])
                own(cid, cid, title)
                new["shares"].update({t: s for t, s in shares.items() if s.get("pk") == cid})
                got["keys"].add(cid)
            elif len(there) == len(alone) == 1:     # в копии у него ещё одно устройство: настройки — оттуда, устройства — нынешние
                new.setdefault("groups", {})[cid] = copy.deepcopy(gs[cid])
                new.setdefault("devices", {})[alone[0]] = copy.deepcopy(devs[alone[0]])
                groups.rekey(new, alone[0], cid)
            else:
                home = None                 # в копии это разные клиенты: новое — тоже отдельно, с нынешними настройками
        for pk in mine:
            name = rows.get(pk) or groups.label(title, devs[pk].get("name") or title)
            if pk in rows:
                got["names"].append(name)
            if home:
                new.setdefault("devices", {})[pk] = copy.deepcopy(devs[pk])
            else:
                own(cid, pk, name)
    for pk in sorted(fresh):
        if pk not in devs:
            name = rows.get(pk) or ((old.get("clients") or {}).get(pk) or {}).get("name") or pk[:8]
            if pk in rows:                  # записи тех, кого на серверах нет, остаются молча
                got["names"].append(name)
            own(pk, pk, name)
            new["shares"].update({t: s for t, s in shares.items() if s.get("pk") == pk})
        for k in ("keys", "cps", "chost", "lhost", "dial"):
            if pk in (old.get(k) or {}):
                new.setdefault(k, {})[pk] = copy.deepcopy(old[k][pk])
    return got


def restore_state(st: dict, new: dict, replaced=frozenset()) -> list:
    """Состояние из копии вместо текущего. Адреса и название этого сервера важнее, чем в копии (переезд): и свои из
    панели, и отсутствие своих — тогда остаётся PUBLIC_HOST из .env, а не IP старого сервера в конфигах, ссылке
    и сертификате. Адрес клиента из копии (#37) остаётся, только если он есть и у этого сервера. Исходящие адреса
    сервера из копии никогда не добавляются в его систему (новый сервер назвался бы чужим адресом): правила, клиенты и
    выходы с адресом, которого здесь нет, переходят на основной. replaced — клиенты серверов, чьи файлы тоже из копии. Клиент,
    которому сервер звонит сам (dial), а в копии этого нет: его сервер остаётся как был, со строками панели в конфиге, — запись
    «снято», и строки уберёт проход; без неё сервер звонил бы вечно, а в панели этого не видно и не снять (Щ2.16). → эти места
    (для сообщения)."""
    calls = {pk: "" for pk in st.get("dial") or {} if pk not in (new.get("dial") or {}) and pk not in replaced}
    own = {k: st["settings"].get(k) for k in OWN_SETTINGS}
    # у остальных протоколов адреса машины — тоже свои (С10): входящие и исходящие этого сервера, не из копии
    own_p = {p: {k: protos.get(st, p, k) for k in protos.OWN} for p in protos.PROTOS if p != "awg"}
    st.clear()
    st.update(new)
    if calls:
        st["dial"] = {**(st.get("dial") or {}), **calls}
    for k, v in own.items():
        st["settings"].pop(k, None)
        if v:
            st["settings"][k] = v
    for p, vals in own_p.items():
        if p not in protos.CONFIGS and not any(vals.values()) and not isinstance(st["settings"].get(p), dict):
            continue                    # SOCKS5, который не включали: нечего оставлять и блока нет — не создавать пустой
        sec = protos.edit(st, p)
        for k, v in vals.items():
            sec.pop(k, None)
            if v:
                sec[k] = v
    ok = set(engine.srv.all_host_choices(st))
    st["chost"] = {k: v for k, v in (st.get("chost") or {}).items() if v in ok}
    inaddr.tidy(st)
    moved: list = []
    srcaddr.normalize(st, moved)
    return moved


def clean_backup_state(new: dict) -> dict:
    """Состояние из резервной копии → проверенное состояние.

    Каждое поле проходит те же проверки, что и при вводе в панели (checks.py, для настроек сервера — users.py):
    идентификаторы из файла попадают в имена наборов nftables, интерфейсов и файлов, поэтому ничего не берём «как
    есть». Неверное поле — ошибка с его именем (checks.backup_field); где копии прощалось и раньше — значение по
    умолчанию (checks.forgive). Здесь же чинится то, что прежние выпуски сохраняли иначе: круги резервов, «как
    резерв» у квоты, прежние имена шаблонов маскировки, IPv6 DNS, подписи правил с именем выхода."""
    if groups.marked(new):              # клиенты из устройств (#88): вид записи — до перевода; правила и лимит в ней — ниже, как у всех
        try:
            groups.check(new["groups"])
        except groups.Bad as e:
            bad(Msg("err.backup_field", field=e.field))
    with checks.any_address():          # «Напрямую — адрес»: какие адреса есть у сервера, решает restore_state
        try:
            # и свой DNS правила с DoH/DoT, и «для кого» правила (как на диске)
            if srcaddr.pinned(new) or dnsaddr.on_disk(new) or protos.marked(new) or revexit.marked(new) or groups.marked(new) or clbal.marked(new):
                new = store_mod.from_disk(copy.deepcopy(new))
            else:
                new = {k: v for k, v in new.items() if k != "devices"}      # без groups — не наше
            # копия из 1.26.0 после отката: там удалили выход, который стоит в «По умолчанию» WireGuard или SOCKS5, — как при запуске
            protos.fix_routes(new)
        except (TypeError, AttributeError, ValueError):
            new = {k: v for k, v in new.items() if k not in ("groups", "devices")}
            # поля неверного вида: проверка ниже назовёт поле, а не «внутренняя ошибка» (П57)
        return _clean_backup_state(new)


def _clean_backup_state(new: dict) -> dict:
    at, soft = checks.backup_field, checks.forgive

    def fail(path: str):
        bad(Msg("err.backup_field", field=path))

    def arr(key: str) -> list:
        v = new.get(key, [])
        if not isinstance(v, list):
            fail(key)
        return v

    def obj(key: str) -> dict:
        v = new.get(key, {})
        if not isinstance(v, dict):
            fail(key)
        return v

    st = json.loads(json.dumps(DEFAULT_STATE))
    st["lists"], st["upstreams"] = [], []

    # списки сетей и доменов
    for i, l in enumerate(arr("lists")):
        f = f"lists[{i}]"
        if not isinstance(l, dict):
            fail(f)
        d = at(f, lambda: checks.list_fields({k: l.get(k) for k in ("kind", "source", "name")}))
        st["lists"].append({"id": at(f, lambda: checks.list_id(st, l.get("id"), d)), **d})

    # выходы: сначала все, потом резервные выходы (могут ссылаться друг на друга)
    raw_ups = arr("upstreams")
    for i, u in enumerate(raw_ups):
        f = f"upstreams[{i}]"
        if not isinstance(u, dict):
            fail(f)
        uid = at(f, lambda: checks.exit_id(st, u.get("id")))
        num = at(f + ".num", lambda: checks.exit_num(st, u.get("num")))
        pc = at(f + ".config", lambda: checks.exit_config(u.get("config")))
        e = {"id": uid, "name": at(f + ".name", lambda: checks.name(u.get("name"))), "num": num, "config": pc.raw,
             "enabled": at(f + ".enabled", lambda: checks.flag(u.get("enabled"), True)),
             "fallback": "direct", "created": u.get("created") if checks.number(u.get("created")) else None,
             "quota": soft(lambda: checks.quota(u.get("quota")), None), "quota_action": "notify",
             "quota_hit": checks.month(u.get("quota_hit")), "quota_warned": checks.month(u.get("quota_warned"))}
        for k in checks.EXIT_RATES:
            if u.get(k) not in (None, "") and (v := at(f"{f}.{k}", lambda: checks.rate(u[k]))):
                e[k] = v
        if "quic" in u and soft(lambda: checks.quic(u["quic"]), False) and pc.kind == "socks5":
            e["quic"] = True
        if u.get("bind") not in (None, "") and (b := at(f + ".bind", lambda: checks.bind(st, u["bind"]))):
            e["bind"] = b            # «Подключаться с адреса» (1.25.0); адрес чужого сервера снимет restore_state
        if u.get("call") not in (None, "") and (c := at(f + ".call", lambda: checks.host_text(u["call"]))):
            e["call"] = c            # на какой адрес звонит сервер обратного выхода (этап 4); нет такого у этого сервера — снимет restore_state
        if u.get("spare") not in (None, "") and (s := at(f + ".spare", lambda: checks.spare(u["spare"], pc))):
            e["spare"] = s
        # свой список сайтов выхода (окно выхода): только если это список доменов из этой же
        # копии и он ещё не принадлежит другому выходу
        own = u.get("own_list")
        ol = Store.lst(st, own) if isinstance(own, str) else None
        if ol and ol["kind"] == "domains" and not any(x.get("own_list") == own for x in st["upstreams"]):
            e["own_list"] = own
        st["upstreams"].append(e)
    for i, u in enumerate(raw_ups):
        st["upstreams"][i]["fallback"] = at(f"upstreams[{i}].fallback", lambda: checks.fallback(
            st, u["id"], u.get("fallback") or "direct", loops_ok=True))
    for u in st["upstreams"]:
        # круг резервов (A → B → A) из копии, сделанной до 1.20.0: в панели его теперь не сохранить, а когда
        # все в круге лежат, клиенты остались бы без связи. Разрываем его резервом «напрямую».
        if checks.fallback_loops(st, u["id"], u["fallback"]):
            u["fallback"] = "direct"
    for i, u in enumerate(raw_ups):
        qa = u.get("quota_action") or "notify"
        if qa == "fallback":          # первые сборки 1.3.0: «как резерв»
            qa = st["upstreams"][i]["fallback"]
        st["upstreams"][i]["quota_action"] = at(f"upstreams[{i}].quota_action",
                                                lambda: checks.quota_action(st, qa, u["id"]))

    # маршрутизация
    r = obj("routing")
    st["routing"] = {"default": at("routing.default", lambda: checks.outbound(st, r.get("default", "direct"))),
                     "rules": at("routing.rules", lambda: checks.rules(st, r.get("rules", [])))}
    if r.get("balance") is not None:
        st["routing"]["balance"] = at("routing.balance", lambda: checks.balance(st, r["balance"]))
    if soft(lambda: checks.strict(r.get("strict")), None):
        st["routing"]["strict"] = True

    # клиенты из устройств: вид записи проверен до перевода с диска (groups.check), здесь — уже как в памяти
    if new.get("groups"):
        st["groups"] = {cid: {"name": g["name"].strip(), "created": g.get("created") if checks.number(g.get("created")) else None,
                              **({"off": True} if g.get("off") else {})} for cid, g in new["groups"].items()}
        st["devices"] = {pk: {"of": d["of"], **{k: v for k, v in d.items() if k in groups.DEV_FIELDS}}
                         for pk, d in new["devices"].items()}

    def whose(pk) -> str:
        """Чьё поле: ключ клиента или номер клиента из устройств этой же копии."""
        return pk if isinstance(pk, str) and pk in st.get("groups", {}) else checks.client_key(pk)

    # политики клиентов
    for pk, c in obj("clients").items():
        f = f"clients.{pk[:12]}"
        at(f, lambda: whose(pk))
        if not isinstance(c, dict):
            fail(f)
        st["clients"][pk] = {**at(f, lambda: checks.client_policy(st, c)), "name": str(c.get("name") or "")[:60]}

    # закрытые ключи клиентов
    for pk, priv in obj("keys").items():
        st["keys"][pk] = at(f"keys.{pk[:12]}", lambda: checks.client_key(pk) and checks.client_key(priv))

    # сроки и лимиты
    for pk, L in obj("limits").items():
        f = f"limits.{pk[:12]}"
        at(f, lambda: whose(pk))
        if not isinstance(L, dict):
            fail(f)
        ao = L.get("auto_off")
        st["limits"][pk] = {
            "expires": soft(lambda: checks.expires(L.get("expires")), None),
            "quota": soft(lambda: checks.quota(L.get("quota")), None),
            "period": soft(lambda: checks.period(L.get("period")), "month"),
            "auto_off": ao if ao == "exp" or (isinstance(ao, str) and ao.startswith("quota:")
                                              and checks.quota_key(ao[6:])) else None,
            "exp_done": soft(lambda: checks.expires(L.get("exp_done")), None),
            "quota_done": checks.quota_key(L.get("quota_done")),
            "exp_warned": soft(lambda: checks.expires(L.get("exp_warned")), None),
            "quota_warned": checks.quota_key(L.get("quota_warned"))}
        for k in ("rate_down", "rate_up"):
            if v := at(f"{f}.{k}", lambda: checks.rate(L.get(k))):
                st["limits"][pk][k] = v

    # свой адрес сервера в конфиге клиента (#37); адреса, которых нет у этого сервера, снимает restore_state
    for pk, h in obj("chost").items():
        st["chost"][pk] = at(f"chost.{pk[:12]}", lambda: checks.client_key(pk) and checks.host_text(h))

    # «Адрес в ссылке» пользователя SOCKS5 при одной «Из локальной сети»: нет такого у этого сервера — в ссылке 127.0.0.1
    for pk, h in obj("lhost").items():
        v = at(f"lhost.{pk[:12]}", lambda: checks.client_key(pk) and checks.link_host(h))
        st.setdefault("lhost", {})[pk] = v

    # сервер звонит клиенту сам (сторона B обратного выхода, этап 3.1, часть 6б): та же проверка, что у API; IPv6 — как в копии (работает
    # ли он здесь, решает проход: на этом сервере такого звонка просто не будет). Снятое и ещё не убранное ("") копии не нужно
    for pk, h in obj("dial").items():
        if v := at(f"dial.{pk[:12]}", lambda: checks.client_key(pk) and checks.dial(h)):
            st["dial"][pk] = v

    # свои I1–I5 клиентов
    for pk, e in obj("cps").items():
        f = f"cps.{pk[:12]}"
        at(f, lambda: checks.client_key(pk))
        if not isinstance(e, dict):
            fail(f)
        p = e.get("preset")
        p = cps.RENAMED.get(p, p) if isinstance(p, str) else p      # прежние имена шаблонов
        entry = at(f, lambda: checks.cps_entry(p, e.get("values")))
        if entry is None:              # «как на сервере» — это отсутствие записи: в копии её не бывает
            fail(f)
        st["cps"][pk] = entry

    # личные ссылки
    for tok, sh in obj("shares").items():
        if not checks.TOKEN_RE.match(tok) or not isinstance(sh, dict):
            fail("shares")
        st["shares"][tok] = {"pk": at("shares", lambda: whose(sh.get("pk"))),
                             "created": sh.get("created") if checks.number(sh.get("created")) else None}

    # настройки: только известные поля. Адрес сервера, второй адрес, адрес для клиентов и название сервера во
    # вкладке — этого сервера, а не из копии (restore_state), поэтому из копии не берутся
    s, out = obj("settings"), st["settings"]
    if "list_update_hours" in s:
        out["list_update_hours"] = at("settings.list_update_hours",
                                      lambda: checks.list_update_hours(s["list_update_hours"]))
    if v := soft(lambda: checks.on_stop(s.get("on_stop")), None):
        out["on_stop"] = v
    if s.get("shaping") is not None and (v := at("settings.shaping", lambda: checks.shaping_limits(s["shaping"]))):
        out["shaping"] = v
    if s.get("client_dns") is not None:
        # IPv6 DNS из копий до 1.6.0 не берём: в туннеле только IPv4
        out["client_dns"] = at("settings.client_dns", lambda: users.check_client_dns(s["client_dns"], old_v6=True))
    # «фильтр по DNS» (dom_filter) и запасной DNS для «Напрямую» (fallback_dns, fallback_dns_on) копий до 1.27.0 не берутся:
    # их больше нет (решение владельца 2026-12-05)
    for k in ("panel_dns", "docker_visible"):
        if (v := soft(lambda: users.check_flag(s.get(k)), None)) is not None:
            out[k] = v
    # «Клиенты видят друг друга» (1.27.0, проверка Ф, Ф1-04): копия до 1.27.0 этого поля не знает — там видели. Неверное — отказ, а
    # не «поля нет»: «нет» строкой открывало клиентов друг другу (Ч2а4.01)
    out["client_to_client"] = at("settings.client_to_client", lambda: users.check_flag(s.get("client_to_client", True)))
    # выключатель AmneziaWG (этап 2.3, часть 1б; Р3, С16): выключенный в копии — выключен и после восстановления; нет поля —
    # включён; неверное — отказ: «выключен», записанное руками не так, молча включало сервер (Ч2а4.01)
    if "awg_on" in s:
        out[protos.switch_key("awg")] = at("settings.awg_on", lambda: users.check_flag(s["awg_on"]))
    # настройки остальных протоколов (1.27.0, этап 2.3, С16): свой блок settings.<протокол> — те же проверки, что у полей
    # AmneziaWG (и у API: _clean_proto); адреса машины — этого сервера, не из копии (restore_state)
    for p in protos.PROTOS:
        if p != "awg" and (sec := _clean_proto(s.get(p), p, f"settings.{p}")):
            out[p] = sec
        # «По умолчанию» протокола (этап 3.1, Р16); нет записи — туда же, куда AmneziaWG: так и из копии до 1.27.0 (С16)
        if p != "awg" and isinstance(s.get(p), dict) and s[p].get(protos.ROUTE) is not None:
            rec = at(f"settings.{p}.route", lambda: checks.route(st, s[p][protos.ROUTE], p))
            protos.set_route(st, p, rec["default"], rec.get("balance"))
    if v := soft(lambda: users.check_dns_enc(s.get("panel_dns_enc")), None):
        out["panel_dns_enc"] = v
    at("settings.client_dns", lambda: users.check_dns_pair(out))       # без «DNS на сервере» одни записи с именем не раздать (#96)
    if out.get("panel_dns") and "panel_dns_enc" not in out:
        out["panel_dns_enc"] = Store.missing_dns_enc(new)     # как при запуске (Store._upgrade): по выпуску копии
    if s.get("client_mtu") not in (None, ""):
        out["client_mtu"] = at("settings.client_mtu", lambda: users.check_mtu(s["client_mtu"]))
    if s.get("client_keepalive") not in (None, "") and \
            (v := at("settings.client_keepalive", lambda: users.check_keepalive(s["client_keepalive"]))):
        out["client_keepalive"] = v
    tg = s.get("telegram")
    if tg is not None:
        if not isinstance(tg, dict):
            fail("settings.telegram")
        out["telegram"] = at("settings.telegram", lambda: checks.telegram(st, notify.defaults(), tg, backup=True),
                             sub=("via",))
    Store.drop_auto_comments_once(st, new)    # копия до 1.21.0: правила из окна выхода с его именем
    Store.client_bot_once(st, new)            # копия до 1.22.0: бот только для уведомлений — без приглашений
    Store.bot_switch_once(st, new)            # копия до 1.23.0: бот без уведомлений, но с управлением — включён
    Store.wg_settings_once(st, new)           # копия до 1.27.0: WireGuard — копия настроек AmneziaWG из копии (С16)
    Store.dns_gone_once(st, new)              # копия до 1.27.0: «фильтра по DNS» и запасного DNS больше нет (отметка)
    Store.dns_shared_once(st, new)            # DNS — общий у всех протоколов (отметка; поля блоков уже не взяты)
    return st


def _clean_proto(w, proto: str, path: str) -> dict:
    """Блок настроек протокола из копии (settings.wg) → проверенный: те же проверки, что у AmneziaWG и у API (users.check_*,
    checks.shaping_limits). Выключатель (С7): выключенный в копии — выключен и после восстановления; нет поля — включён (как у
    новых и обновившихся). Остальные галочки копии прощались всегда — неверное как нет (у них «нет» — безопасная сторона);
    выключатель, MTU, keepalive и ограничение скорости — отказ с именем поля, как у AmneziaWG. DNS — общий (settings), здесь
    его нет."""
    at, soft = checks.backup_field, checks.forgive
    if not isinstance(w, dict):
        return {}                     # нет блока или он не того вида — умолчания (так прощал копии этап 2.2)
    out = {}
    own = protos.FIELDS[proto]          # только поля его набора (у SOCKS5 — без MTU, keepalive и «видят друг друга», Р26)
    if "on" in w:
        out[protos.switch_key(proto)] = at(f"{path}.on", lambda: users.check_flag(w["on"]))
    # DNS — один на все протоколы (владелец 2026-12-10 12:29; этап 2.4, часть 2б): его настройки — только в settings, из блока
    # протокола (копия ветки 1.27.0 этапа 2.3) не берутся
    for k in ("docker_visible", "client_to_client"):
        if k in own and (v := soft(lambda: users.check_flag(w.get(k)), None)) is not None:
            out[k] = v
    if "client_mtu" in own and w.get("client_mtu") not in (None, ""):
        out["client_mtu"] = at(f"{path}.client_mtu", lambda: users.check_mtu(w["client_mtu"]))
    if "client_keepalive" in own and w.get("client_keepalive") not in (None, "") and \
            (v := at(f"{path}.client_keepalive", lambda: users.check_keepalive(w["client_keepalive"], ranges=False))):
        out["client_keepalive"] = v
    if w.get("shaping") is not None and (v := at(f"{path}.shaping", lambda: checks.shaping_limits(w["shaping"]))):
        out["shaping"] = v
    # «Принимать подключения» входа SOCKS5 (Р27, С27; этап 2.4, часть 4в): та же проверка, что у API (users.check_socks_accept);
    # неверное или обе снятые — отказ с именем поля (молча «обе» открыло бы прокси интернету, «ни одной» не бывает); обе
    # отмечены — без записи, как после сохранения на «Сервере» (_tidy)
    if "accept" in own and w.get("accept") is not None:
        acc = at(f"{path}.accept", lambda: users.check_socks_accept(w["accept"]))
        if not all(acc.values()):
            out["accept"] = acc
    return out


def clean_server_files(srv: dict, kind: str, field: str = "server") -> tuple[awgserver.ServerConf, dict[str, str]]:
    """Файлы сервера из резервной копии → проверенный конфиг и служебные файлы. Одна проверка у обоих серверов (С16):
    AmneziaWG — раздел server, WireGuard — server_wg (field — имя раздела в ошибке у поля)."""
    files = srv.get("files")
    if not isinstance(files, dict):
        bad("err.backup_format")
    conf = files.get(srv.get("conf") or "")
    if not isinstance(conf, str):
        bad("err.backup_format")
    sc = awgserver.parse(conf)
    if not awgconf.KEY_RE.match(sc.get("PrivateKey")) or not sc.network:
        bad("err.backup_format")
    if not awgserver.foreign_ok(conf, sc):
        bad(Msg("err.backup_field", field=f"{field}.conf"))
    for p in sc.peers:
        if not awgconf.KEY_RE.match(p.public_key) or (p.psk and not awgconf.KEY_RE.match(p.psk)):
            bad(Msg("err.backup_field", field=f"{field}.peers"))
        # поле приходит только из копии (у клиентов панели — /32 из подсети), проверка — здесь (Л4.02)
        if not awgserver.allowed_ips_ok(p.allowed_ips):
            bad(Msg("err.backup_field", field=f"{field}.peers.AllowedIPs"))
    if awgserver.peers_cover_all(sc.peers):
        bad(Msg("err.backup_field", field=f"{field}.peers.AllowedIPs"))
    awgserver.safe_hooks(sc, kind == "host")
    out = {}
    for name in ("wireguard_psk.key", "wireguard_server_public_key.key"):
        text = files.get(name)
        if text is None:
            continue
        if not isinstance(text, str) or not awgconf.KEY_RE.match(text.strip()):
            bad(Msg("err.backup_field", field=f"{field}.{name}"))
        out[name] = text.strip() + "\n"
    if isinstance(files.get("clientsTable"), str):
        out["clientsTable"] = awgserver.render_clients_table(
            awgserver.parse_clients_table(files["clientsTable"]))
    return sc, out


def clean_wg_files(srv: dict, host_mode: bool) -> tuple[awgserver.ServerConf, str | None]:
    """Раздел server_wg копии (сервер WireGuard, 1.27.0, этап 2.3, С16) → проверенный конфиг и имена клиентов: та же проверка,
    что у сервера AmneziaWG (clean_server_files: ключи, AllowedIPs, «весь интернет половинками», команды PostUp/PostDown —
    режима этого сервера: в контейнере их нет, на хосте — стандартный NAT панели), и то, что WireGuard не примет: ничего от
    AmneziaWG (маскировка, I1–I5, H1–H4 — к серверу WireGuard из AmneziaWG ничего не просачивается: на ядре он не поднялся бы, на
    amneziawg-go не принял бы обычных клиентов) и подсеть — как на «Сервере» (IPv4, не уже /29). SaveConfig — прочь (конфиг
    хранит панель, Л4.01)."""
    if not isinstance(srv, dict):
        bad("err.backup_format")
    sc, out = clean_server_files(srv, "host" if host_mode else "router", "server_wg")
    if any(awgserver.canon(k) in awgserver.AWG_PARAMS for k, _ in sc.iface) or not users.subnet_shape_ok(sc.network):
        bad(Msg("err.backup_field", field="server_wg.conf"))
    awgserver.drop_save_config(sc)
    return sc, out.get("clientsTable")


def clean_socks_files(srv) -> tuple[awgserver.ServerConf, str | None]:
    """Раздел server_socks копии (вход SOCKS5, этап 2.4, часть 4в, С32) → проверенный файл панели и имена. Файл собирается
    заново только из проверенного (свой файл панели — ничего «как есть»): подсеть — как на «Сервере» (IPv4, не уже /29;
    users.subnet_shape_ok), порт 1–65535 (занят ли здесь — _plan_ports), у пользователя — номер видом ключа клиента (по нему
    его личные правила, выход, сроки и лимиты), один адрес /32 в подсети (не адрес сети, не широковещательный и не первый —
    он «сервера»), логин и пароль — та же проверка, что у API (checks.socks_login, socks_password: строка Password и ссылка
    socks5:// остаются одной строкой), номер, адрес и логин — у двух одинаковыми не бывают (и у выключенных). Выключенный —
    выключен. Что ещё было в файле (ключи, команды) — не берётся. Управляющие знаки — отказ, как у серверов VPN."""
    f = "server_socks"
    if not isinstance(srv, dict) or not isinstance(srv.get("files"), dict):
        bad("err.backup_format")
    conf = srv["files"].get(socksbox.CONF_NAME)
    if not isinstance(conf, str):
        bad("err.backup_format")
    if not awgserver.plain_text_ok(conf):
        bad(Msg("err.backup_field", field=f"{f}.conf"))
    raw = awgserver.parse(conf)
    net = raw.network
    if net is None or not users.subnet_shape_ok(net) or not 1 <= raw.port <= 65535:
        bad(Msg("err.backup_field", field=f"{f}.conf"))
    n = net.network
    first = next(n.hosts())
    sc = awgserver.ServerConf()
    sc.set("Address", f"{first}/{n.prefixlen}")
    sc.set("ListenPort", str(raw.port))
    ids, addrs, names = set(), {str(first)}, set()
    for p in raw.peers:
        if not awgconf.KEY_RE.match(p.public_key) or p.public_key in ids:
            bad(Msg("err.backup_field", field=f"{f}.peers"))
        ids.add(p.public_key)
        try:
            ip = ipaddress.ip_interface(p.allowed_ips.strip())
        except ValueError:
            ip = None
        if ip is None or ip.network.prefixlen != 32 or ip.ip not in n or \
                ip.ip in (n.network_address, n.broadcast_address) or str(ip.ip) in addrs:
            bad(Msg("err.backup_field", field=f"{f}.peers.AllowedIPs"))
        addrs.add(str(ip.ip))
        login, pw = socksbox.login_of(p)
        checks.backup_field(f"{f}.peers.Login", lambda: checks.socks_login(login))
        if login in names:
            bad(Msg("err.backup_field", field=f"{f}.peers.Login"))
        names.add(login)
        checks.backup_field(f"{f}.peers.Password", lambda: checks.socks_password(pw))
        q = awgserver.Peer(p.public_key, "", f"{ip.ip}/32", enabled=p.enabled)
        q.extra = [("Login", login), ("Password", pw)]
        sc.peers.append(q)
    table = srv["files"].get(socksbox.TABLE_NAME)
    table = awgserver.render_clients_table(awgserver.parse_clients_table(table)) if isinstance(table, str) else None
    return sc, table


@app.post("/api/restore")
def restore_backup(req):
    """«Восстановить из файла»: состояние панели и, если просили, файлы серверов — AmneziaWG (server), WireGuard (server_wg,
    1.27.0, этап 2.3, С16) и входа SOCKS5 (server_socks, этап 2.4, часть 4в, С32). Всё проверяется до первой записи: поля
    состояния, файлы серверов, подсети и порты, какими они станут (одна проверка подсети — users.subnet_clash, порта —
    wginput.port_problem; у SOCKS5 — TCP и UDP)."""
    body = req.json(BACKUP_BODY)
    b = body.get("backup")
    if not isinstance(b, dict) or b.get("format") != BACKUP_FORMAT or not isinstance(b.get("state"), dict):
        bad("err.backup_format")
    if not all(k in b["state"] for k in ("routing", "upstreams", "lists", "settings")):
        bad("err.backup_format")
    new = clean_backup_state(b["state"])
    with engine.lock:           # целиком: проход между настройками и файлами выключил бы сервер по копии под рукой
        return _restore(body, b, new)


def _restore(body: dict, b: dict, new: dict) -> dict:
    srv = b.get("server") if body.get("server") else None
    t = users.server_of(engine.target)       # сервер AmneziaWG (в режиме контейнера — вход, 1.27.0)
    if t is not None:
        t = engine.srv._alive(t)             # с нынешним процессом: его контейнер мог быть сделан заново только что
    sc = None
    cur = None
    off = False
    srv_files: dict[str, str] = {}
    if srv:
        if not isinstance(srv, dict):
            bad("err.backup_format")
        if not t or not t.exists:
            bad("srv.no_server")
        kind = getattr(t, "base_kind", t.kind)      # выключенный AmneziaWG (system.AwgOff) — тем, чем он был бы включённым
        if srv.get("kind") != kind:
            bad("err.backup_kind")
        sc, srv_files = clean_server_files(srv, kind)
        off = isinstance(t, system.AwgOff)
        cur = engine.srv.load(t)[0] if t.read_file(t.conf_path) else None
        # контейнер приложения AmneziaVPN: подсеть вписана в его start.sh, и с другой подсетью у клиентов «Напрямую» не
        # было интернета (Л4.12); «Сервер» её там не меняет — и копия тоже. Отказ — до того, как что-то записано
        if kind != "host" and cur is not None and cur.network and sc.network \
                and cur.network.network != sc.network.network and not engine.srv.subnet_follows_conf(t):
            bad(Msg("err.backup_subnet", backup=str(sc.network.network), now=str(cur.network.network)))
        # вид подсети — как на «Сервере» (Ч2а6.02: /30 и /32 из копии, поправленной руками, вставали молча, а новому клиенту
        # адреса уже не было). Та, что у этого сервера и сейчас, — можно: чужой сервер, который панель подхватила с узкой
        # подсетью, иначе не восстановился бы из своей же копии
        if not users.subnet_shape_ok(sc.network) and _net(cur) != _net(sc):
            bad(Msg("err.backup_field", field="server.conf"))
    # нет раздела (копия до 1.27.0, из демо, сервер WireGuard ещё не создан) — сервер WireGuard не трогается (С16)
    wg = _wg_plan(b["server_wg"]) if body.get("server_wg") and b.get("server_wg") is not None else None
    # вход SOCKS5 (этап 2.4, часть 4в): нет раздела (копия до этой части, из демо, вход не включали) или галочки — не трогается
    sx = _socks_plan(b["server_socks"]) if body.get("server_socks") and b.get("server_socks") is not None else None
    _check_subnets(sc, wg, sx, cur)
    want = sc.port if sc is not None else None
    # порты, которые держат туннели нынешних обратных выходов: те уйдут раньше, чем поднимутся серверы (Engine.exit_ports_free)
    freed = engine.exit_ports_held()
    rev = [(u["name"], p) for u in new["upstreams"] if (p := revexit.listen_port(u, engine.parsed))]
    was = _ports_now(cur, wg, sx)
    notes = _plan_ports(t, sc, cur, off, wg, sx, freed, {p for _, p in rev})
    taken = _ports_after(t, sc, cur, off, wg, sx)
    exits = _plan_exits(rev, taken, freed | (was - taken))

    files = sc is not None or wg is not None or sx is not None
    if files:
        store.restoring(True)   # до первой записи; не записалась (нет места) — ничего и не тронуто
    try:
        if files:
            # новые клиенты серверов — раньше правил с их адресами: до прохода они закрыты (Engine.shut)
            try:
                engine.shut({p: _net(x) for p, x in (("awg", sc), ("wg", wg and wg["sc"]), ("socks", sx and sx["sc"])) if x is not None})
            except (system.SysError, OSError, subprocess.SubprocessError) as e:
                bad(msg_of(e), 500)
        # путь клиента сменился — обрыв (Щ2.05)
        replaced = _peers(cur, wg["old"] if wg is not None else None)
        gone = replaced | _peers(sx["old"] if sx is not None else None)
        known, newer = known_keys(b, new), {}

        def put(st):
            newer.update(keep_newer(st, new, known, gone))
            return restore_state(st, new, replaced)
        moved, changed = routing.mutate_paths(put)
    except BaseException:
        if files:
            store.restoring(False)
            engine.applied_hash = None      # закрытых откроет набор прохода
            engine.trigger()
        raise
    restarted = False
    try:
        engine.exit_ports_free(store.snapshot(), taken)
        engine.tell()           # настройка копии, которой больше нет, была включена (Store: TELL)
        engine.traffic.replace(b.get("traffic") or {}, keep=newer["keys"])
        if sc is not None:
            notes = _restore_awg(t, sc, srv_files, kind, off, cur, want, notes)
            restarted = not off
            engine.event("warn", Msg("ev.restored_server"))
        if wg is not None:
            restarted = _restore_wg(wg) or restarted
            engine.event("warn", Msg("ev.restored_wg"))
        if sx is not None:
            restarted = _restore_socks(sx) or restarted
            engine.event("warn", Msg("ev.restored_socks"))
    except Exception as e:  # noqa: BLE001 — настройки уже из копии: «ничего не сохранено» было бы неправдой (Ч6.18)
        log.exception("restore")
        full = isinstance(e, OSError) and e.errno == errno.ENOSPC
        msg = Msg("ev.restore_cut", error=Msg("bk.cut_space") if full else msg_of(e))
        engine.event("error", msg)
        store.restoring(False)      # сказано сейчас — следующему запуску повторять нечего
        engine.applied_hash = None
        engine.trigger()
        bad(msg, 507 if full else 500)
    if files:
        store.restoring(False)
    else:
        engine.event("info", Msg("ev.restored"))
    said = []
    if moved:
        said.append(Msg("ev.restored_addrs", where=moved[:6], n=len(moved)))
    for proto, want, got, kept in notes:
        if kept:                        # порт свободен, а взять его панель не может (_port_moves)
            said.append(Msg("ev.restored_port_kept", backup=want, port=got))
        elif proto == "socks":          # у SOCKS5 не конфиги, а ссылки (Р28)
            said.append(Msg("ev.restored_port_socks", backup=want, port=got))
        else:
            said.append(Msg("ev.restored_port", proto=protos.TITLE.get(proto, proto), backup=want, port=got))
    said += exits
    for key, who in (("ev.restored_newer", newer["names"]), ("ev.restored_newer_block", newer["block"])):
        if who:
            said.append(Msg(key, names=[*who[:6], *([f"+{len(who) - 6}"] if len(who) > 6 else [])]))
    for m in said:
        engine.event("warn", m)
    _socks_now(store.snapshot())
    engine.applied_hash = None
    engine.trigger()
    threading.Thread(target=lambda: engine.refresh_lists(False), daemon=True).start()
    out = {"ok": True, "restarted": restarted, **routing.reconnect(changed)}
    if moved:                   # места с адресами, которых у этого сервера нет: теперь основной адрес
        out.update(moved=moved[:6], moved_n=len(moved))
    if notes:                   # порт сервера из копии здесь занят (kept — не взят): его клиентам нужны новые конфиги
        out["ports"] = [{"proto": p, "backup": w, "port": g, **({"kept": True} if k else {})} for p, w, g, k in notes]
    if said:                    # то же словами — окну восстановления: раньше об этом знал только «Журнал» (Ч5.03)
        out["notes"] = said
    return out


def _awg_port_now(off: bool, port: int | None) -> int | None:
    """Порт, на котором сервер AmneziaWG работал последним: у выключенного, которому порт сменили до включения, он — в записи
    выключателя (его и публикует Docker), а в конфиге — уже новый."""
    last = system.awg_off_last() if off else None
    return last.port if last is not None and last.port else port


def _restore_awg(t, sc, files: dict[str, str], kind: str, off: bool, cur, want: int | None, notes: list) -> list:
    """Файлы сервера AmneziaWG из копии — в его папку и в работу; без возврата: копия — как есть. Порт из копии у своего
    контейнера — тем же путём, что смена порта на «Сервере» (Target.change_port: порт задаёт Docker при создании); не вышло —
    сервер из копии на прежнем порту, строкой в notes. Выключенный прочитает файлы, когда его включат, — и с портом из копии
    (awg_off_forget). → notes."""
    awgserver.upgrade_i1(sc)                  # старый I1 AmneziaVPN в копии
    if kind == "host" and awgserver.drop_save_config(sc):     # Л4.01
        engine.event("warn", Msg("ev.saveconfig_off"))
    real = _awg_port_now(off, cur.port if cur is not None else None)
    port = (real, sc.port) if real and real != sc.port else None
    prev = None
    if port:
        same = awgserver.parse(sc.render())
        same.set("ListenPort", str(port[0]))
        prev = same.render()
    if off:
        # раньше файлов: оборвись здесь — «последний рабочий» прежнего сервера не вернёт его ключ к клиентам копии. Контейнера
        # нет (его сделает установщик — по конфигу) — прежнего порта тоже нет
        system.awg_off_forget(prev if not t.missing else None)
    engine.srv.keep_notes(t, t.read_file(t.conf_path))
    # все файлы или ни одного (users: Ч3б.02): новый ключ со старым списком имён хуже прежнего целиком
    t.write_files([(t.conf_path, sc.render(), 0o600),
                   *((f"{t.dir}/{n}", text, 0o644 if n == "clientsTable" else 0o600) for n, text in files.items())])
    if off:
        return notes
    if isinstance(t, system.HostTarget):
        system.open_firewall_udp(t, sc.port)
    try:
        if port and kind != "host":
            try:
                t.change_port(port[0], port[1], prev)
            except system.SysError as e:
                log.warning("restore: port %s: %s", port[1], e)
                notes = [x for x in notes if x[0] != "awg"] + [("awg", want, port[0], False)]
                if getattr(e.msg, "key", None) in ("srv.port_mark", "sys.gate_failed"):       # смены не было — контейнер ещё с прежним конфигом
                    t.restart()
        else:
            t.restart()
    except (system.SysError, OSError, subprocess.SubprocessError) as e:
        # файлы на месте, а сервер не поднялся: поднимать его — дело прохода; остальные серверы копии — восстановить
        log.warning("restore: %s", e)
        engine.event("error", Msg("ev.server_start_failed", error=msg_of(e)))
    return notes


def _wg_plan(srv) -> dict:
    """Раздел server_wg копии → что будет записано (до любой записи): где сервер WireGuard этого сервера (папка на диске
    хоста — в обоих режимах одна), проверенный конфиг и имена, его нынешний конфиг (порт, подсеть — для проверок и уборки).
    Сервера WireGuard здесь нет (демо, папка установки не известна) — отказ: восстановите без него."""
    host = getattr(engine.target, "kind", None) == "host"
    if getattr(engine.target, "kind", None) not in ("router", "host"):
        bad("err.backup_no_wg")
    hd = wginput.host_dir()
    if not hd:
        bad("err.backup_no_wg")
    sc, table = clean_wg_files(srv, host)
    return {"hd": hd, "sc": sc, "table": table, "old": wginput.read_conf(hd), "host": host}


def _socks_plan(srv) -> dict:
    """Раздел server_socks копии → что будет записано (до любой записи): папка входа SOCKS5 этого сервера (на диске хоста, в
    обоих режимах одна), проверенный файл панели и имена, его нынешний файл (порт и подсеть — для проверок и уборки).
    Входа здесь нет (демо, папка установки не известна) — отказ: восстановите без него."""
    host = getattr(engine.target, "kind", None) == "host"
    if getattr(engine.target, "kind", None) not in ("router", "host"):
        bad("err.backup_no_socks")
    hd = socksbox.host_dir()
    if not hd:
        bad("err.backup_no_socks")
    sc, table = clean_socks_files(srv)
    return {"hd": hd, "sc": sc, "table": table, "old": socksbox.read_conf(hd), "host": host}


def _socks_port_now() -> int | None:
    """Порт входа SOCKS5 этого сервера (из его файла на диске, и у выключенного: включат — он откроет его снова) — его не
    берут порты других протоколов (одна проверка порта). Нет входа — None."""
    if getattr(engine.target, "kind", None) not in ("router", "host"):
        return None
    try:
        sc = socksbox.read_conf()
    except Exception:  # noqa: BLE001
        return None
    return sc.port if sc is not None and sc.port else None


def _net(sc) -> str | None:
    """Подсеть из конфига строкой; None — конфига или подсети нет."""
    return str(sc.network.network) if sc is not None and sc.network else None


def _check_subnets(sc, wg, sx=None, cur=None) -> None:
    """Подсети серверов после восстановления — одна проверка (users.subnet_clash, как смена на «Сервере»): подсеть из копии
    не на подсети другого протокола такой, какой та станет (из этой же копии или нынешняя этого сервера, у выключенного — с
    диска и «последний рабочий»), и не на сети связи маршрутизатора. У маршрутизатора две одинаковые подсети — ответы не тому
    серверу: у всех клиентов одного из протоколов нет интернета, а панель «зелёная» (проверка Ц, Ц1-01). И не на сети самого
    сервера (Docker, его адреса; Ч2а6.05) — кроме подсети, которая у протокола здесь и сейчас (cur — конфиг AmneziaWG): копия
    этого же сервера возвращается как есть. Отказ — до записи."""
    restored = {}
    now = {"awg": _net(cur), "wg": _net(wg["old"]) if wg is not None else None, "socks": _net(sx["old"]) if sx is not None else None}
    if sc is not None and sc.network:
        restored["awg"] = str(sc.network.network)
    if wg is not None:
        restored["wg"] = str(wg["sc"].network.network)
    if sx is not None:
        restored["socks"] = str(sx["sc"].network.network)
    for p in sorted(restored, key=lambda x: x != "wg"):     # сначала WireGuard: его подсеть меняется копией и с нынешней
        others = [(q, str(n)) for q, n in engine.srv._other_nets_of(p) if q not in restored]
        others += [(q, n) for q, n in restored.items() if q != p]
        hit = engine.srv.subnet_clash(restored[p], others)
        if hit is None or hit[0] == "here" and restored[p] == now.get(p):
            continue
        title = protos.TITLE.get(p, p)
        if hit[0] == "link":
            bad(Msg("err.backup_subnet_link", proto=title, backup=restored[p], net=hit[1]))
        if hit[0] == "here":
            bad(Msg("err.backup_subnet_here", proto=title, backup=restored[p], net=hit[1]))
        if p == "awg" and hit[0] == "wg":           # подсеть WireGuard этого сервера (копия его не трогает)
            bad(Msg("err.backup_subnet_wg", backup=restored[p], net=hit[1]))
        bad(Msg("err.backup_subnet_proto", proto=title, backup=restored[p], other=protos.TITLE.get(hit[0], hit[0]),
                net=hit[1]))


def _port_moves(t) -> bool:
    """Может ли панель поставить AmneziaWG на порт из копии: сервер на хосте и свой контейнер — да (и выключенный: применит
    включение; и контейнер, которого сейчас нет: установщик сделает его по конфигу). Контейнер, поставленный не панелью, —
    его программа порт назначила сама, пересоздавать его молча нельзя; остановленный командой Docker запускает человек, а тот, что
    не запускается (Ш3.10), — панель как есть: с новым портом они не подключились бы — сказать (Ч6.05)."""
    if getattr(t, "base_kind", t.kind) == "host":
        return True
    if isinstance(t, system.AwgOff) and (t.missing or t.hand or t.down is not None):
        return t.missing
    try:
        return routernet.input_dir(t.name) is not None
    except (system.SysError, OSError):
        return False


def _awg_now(t, cur) -> int | None:
    """Порт AmneziaWG этого сервера сейчас: из его конфига (cur — уже прочитанный)."""
    if cur is not None:
        return cur.port
    try:
        return awgserver.parse(t.read_file(t.conf_path) or "").port if t else None
    except Exception:  # noqa: BLE001
        return None


def _wg_now() -> int | None:
    """Порт сервера WireGuard этого сервера (с диска, и у выключенного)."""
    if getattr(engine.target, "kind", None) not in ("router", "host"):
        return None
    try:
        now = wginput.read_conf()
    except Exception:  # noqa: BLE001
        return None
    return now.port if now is not None else None


def _ports_now(cur, wg, sx) -> set[int]:
    """Порты, с которых серверы, чьи файлы — из копии, могут уйти."""
    return {p for p in (cur.port if cur is not None else None,
                        wg["old"].port if wg is not None and wg["old"] is not None else None,
                        sx["old"].port if sx is not None and sx["old"] is not None else None) if p}


def _ports_after(t, sc, cur, off: bool, wg, sx) -> set[int]:
    """Порты серверов всех протоколов после восстановления (_plan_ports их уже выбрала) — и выключенных, и тот, что держит за собой
    выключенный AmneziaWG."""
    now = _awg_now(t, cur)
    awg = sc.port if sc is not None else now
    held = system.awg_held_ports() if sc is None else [_awg_port_now(off, now)] if off else []
    return {int(p) for p in (awg, wg["sc"].port if wg is not None else _wg_now(),
                             sx["sc"].port if sx is not None else _socks_port_now(), *held) if p}


def _plan_exits(rev: list[tuple[str, int]], servers: set[int], freed: set[int]) -> list[Msg]:
    """Порты обратных выходов копии — той же проверкой, что в окне выхода (api/exits._reverse_port; Щ2.02), но по тому, что будет
    после восстановления: порты серверов — какими они станут, freed — порты, которые освобождаются (прежние выходы, серверы, ушедшие
    на порт из копии). Занят — выход всё равно восстановлен, а человеку — строка: раньше ответ был «готово», а выход не запускался.
    rev — [(имя, порт)] в порядке копии: из двух на одном порту работает первый."""
    if not rev:
        return []
    used, others, said = wginput.udp_ports_in_use() - freed, set(servers), []
    for name, port in rev:
        why = wginput.port_problem(port, used=used, others=others, exits=())
        if why is not None:
            if why.key == "srv.port_busy":
                why = Msg("sys.exit_port_busy", port=port)
            said.append(Msg("ev.restored_exit_port", name=name, why=why))
        others.add(port)
    return said


def _plan_ports(t, sc, cur, off: bool, wg, sx=None, freed=frozenset(), exits=frozenset()) -> list[tuple[str, int, int, bool]]:
    """Порты серверов после восстановления (до записи) — одна проверка порта (wginput.port_problem, как на «Сервере»): порт
    из копии свободен — он (старые конфиги клиентов работают и на новом сервере с тем же адресом); занят на этом сервере
    программой, опубликованным портом Docker или другим протоколом — нынешний порт этого сервера (нет нынешнего — случайный
    свободный), событием: клиентам нужны новые конфиги. Так же — своему контейнеру AmneziaWG и выключенному: раньше они молча
    оставались на нынешнем, и после новой установки (все серверы выключены, порт случайный) по старым конфигам не подключался
    никто (Ч6.05). Где панель порт поставить не может (_port_moves), — нынешний, и об этом — строкой. Порт сервера, который
    копия перезапускает, — не «занят»: он уходит; у выключенного — держится за ним до включения. Вход SOCKS5 (этап 2.4,
    часть 4в) — последним и по занятым TCP **и** UDP, с пробой самих сокетов (порт откроет панель в сети хоста), не на порту
    AmneziaWG и WireGuard, какими они станут; его порт — нынешний или из копии — не берёт ни один другой протокол. Порты обратных
    выходов — тоже по состоянию из копии, а не по нынешнему (Щ2.04): freed — их держат туннели, которые уйдут раньше, чем поднимется
    сервер, — свободны; exits — порты выходов копии: порт сервера из копии важнее (по нему подключаются его клиенты), а нынешний и
    случайный их обходят. Меняет ListenPort в конфигах sc, wg["sc"] и sx["sc"]. → [(протокол, порт из копии, порт после
    восстановления, порт свободен, но не взят)]."""
    notes = []
    used = wginput.udp_ports_in_use() - freed
    sx_old = sx["old"].port if sx is not None and sx["old"] is not None and sx["old"].port else None
    socks_port = sx["sc"].port if sx is not None else _socks_port_now()
    wg_old = wg["old"].port if wg is not None and wg["old"] is not None else None
    awg_now = _awg_now(t, cur)
    if sc is not None and cur is not None and sc.port != cur.port and not _port_moves(t):
        notes.append(("awg", sc.port, cur.port, True))
        sc.set("ListenPort", str(cur.port))
    elif sc is not None:
        # порт из копии, если он здесь свободен (до 1.27.0 на хосте брался как есть — и на порту WireGuard этого сервера
        # AmneziaWG не поднялся бы)
        wg_port = wg["sc"].port if wg is not None else _wg_now()
        want = sc.port
        got = _free_port(want, awg_now, [wg_port, socks_port], used - {awg_now} - ({wg_old} if wg is not None else set()), exits, proto="awg")
        if got != want:
            sc.set("ListenPort", str(got))
            notes.append(("awg", want, got, False))
    awg_final = sc.port if sc is not None else awg_now
    # выключенный AmneziaWG до включения остаётся и на своём прежнем порту: контейнер его держит, неудачное включение вернёт
    real = _awg_port_now(off, awg_now)
    held = system.awg_held_ports() if sc is None else [real] if off and real != awg_final else []
    if wg is not None:
        busy = used - ({awg_now} if sc is not None else set())      # AmneziaWG из копии уходит со своего порта
        want = wg["sc"].port
        got = _free_port(want, wg_old, [awg_final, socks_port, *held], busy, exits, proto="wg")
        if got != want:
            wg["sc"].set("ListenPort", str(got))
            notes.append(("wg", want, got, False))
    if sx is not None:
        wg_final = wg["sc"].port if wg is not None else _wg_now()
        # уходят со своих портов AmneziaWG и WireGuard из копии — их порт вход может взять (сервер уходит с него сейчас, при
        # восстановлении, а порт входу передаёт проход позже). Нынешний порт самого входа — не «занят» (port_problem). Наоборот
        # — нет: порт, который держит работающая программа входа до прохода, серверу VPN, который поднимается прямо сейчас, не
        # отдать (Docker не опубликовал бы его) — у них порт входа в others
        leaving = {p for p in (awg_now if sc is not None else None, wg_old if wg is not None else None) if p} | set(freed)
        busy = (used | socksbox.tcp_ports_in_use()) - leaving
        want = sx["sc"].port
        got = _free_port(want, sx_old, [awg_final, wg_final, *held], busy, exits, socksbox.pick_port,
                         lambda p: p in leaving or socksbox.port_free(p))
        if got != want:
            sx["sc"].set("ListenPort", str(got))
            notes.append(("socks", want, got, False))
    return notes


def _free_port(want, current, others, used, exits=(), pick=None, probe=None, proto=None) -> int:
    """Порт из копии, если он здесь свободен (wginput.port_problem; probe — и пробой самих сокетов: у входа SOCKS5); иначе
    нынешний (если не занят другим протоколом и обратным выходом копии — exits); иначе случайный свободный (pick:
    wginput.pick_port, у SOCKS5 — socksbox.pick_port — свободный и для TCP, и не 1080)."""
    others = [p for p in others if p]
    if want and wginput.port_problem(want, current, used=used, others=others, exits=(), proto=proto) is None and \
            (probe is None or int(want) == current or probe(int(want))):
        return int(want)
    if current and current not in others and current not in exits:
        return int(current)
    return (pick or wginput.pick_port)(avoid=[*others, *exits], used=used)


def _restore_socks(sx: dict) -> bool:
    """Файлы входа SOCKS5 из копии — в его папку и в работу (этап 2.4, часть 4в; С32) тем же путём, что смена порта и подсети
    на «Сервере» (users.update_socks): другая подсеть — в режиме хоста сначала его кабель, пересылка и NAT прежней (host_down
    читает подсеть из файла — до записи), потом файлы (файл стража прежней подсети — прочь), потом контейнер — заново
    (работающий и остановленный: страж и маршрут local прежней подсети уходят с ним); та же подсеть — только файлы. Дальше —
    сразу (_socks_now, тот же путь, что после сохранения на «Сервере»): включён ли вход и «Принимать подключения» — из
    восстановленных настроек, файл настроек программы — по факту с новыми пользователями и reload (обрываются только те, у
    кого изменились логин или пароль, и удалённые: соль прежних паролей остаётся), новый порт передаст проход. Как у других
    серверов — без возврата. → сделан ли вход заново."""
    hd, sc = sx["hd"], sx["sc"]
    old = sx["old"]
    moved = old is None or old.network is None or old.network.network != sc.network.network
    with engine.lock:
        t = engine.target
        if moved and sx["host"] and old is not None:
            for line in socksbox.host_down(t.native, hd):
                log.info("SOCKS5 input after a restore: %s", line)
        socksbox.put_files(hd, sc.render(), sx["table"], moved)
        if not moved or not socksbox.exists():
            return False                    # пользователи — программе сразу (_socks_now: файл настроек и reload)
        try:
            socksbox.recreate()             # _socks_now сделает его заново: страж новой подсети — до запуска (ensure)
        except Exception as e:  # noqa: BLE001 — не убрался: вслух; его пользователи не входят (адрес новой подсети не
            # привязать — отказ, а не мимо), пока вход не сделают заново (выключатель)
            engine._socks_failed(e)
            return False
        return True


def _socks_now(st: dict) -> None:
    """Вход SOCKS5 — сразу по восстановленным настройкам (выключен ли, «Принимать подключения», файлы), до ответа, как
    сохранение на «Сервере» (users.update_socks): копия, где он выключен или открыт только локальной сети, не оставляет порт
    открытым до следующего прохода. Демо и цели без маршрутизатора — ничего (_sync_socks_input сам знает)."""
    t = engine.target
    sync = getattr(engine, "_sync_socks_input", None)
    if t is None or not callable(sync) or getattr(t, "kind", None) not in ("router", "host"):
        return
    with engine.lock:
        try:
            sync(t, st)
        except Exception as e:  # noqa: BLE001 — сделает проход
            log.warning("SOCKS5 input after a restore: %s", e)


def _restore_wg(wg: dict) -> bool:
    """Файлы сервера WireGuard из копии — в его папку и в работу (1.27.0, этап 2.3, С16). Включён — режим контейнера: вход
    пересоздаётся (следующий проход — тем же порядком, что при создании: файл стража новой подсети, к связи до запуска,
    wginput.ensure); режим хоста — перезапуск службы, порт — в ufw, правило NAT прежней подсети прочь (PostDown при
    перезапуске читает уже новый файл). Выключен — только файлы: включат — поднимется с ними (С7). Как у AmneziaWG — без
    возврата: копия — как есть. → перезапущен ли сервер."""
    hd, sc = wg["hd"], wg["sc"]
    old_net = str(wg["old"].network.network) if wg["old"] is not None and wg["old"].network else None
    with engine.lock:
        on = engine.wg_on(store.snapshot())
        live = users.server_of(engine.target, "wg")
        wginput.put_files(hd, sc.render(), wg["table"])
        if wg["host"]:
            if live is None or not wginput.host_active():
                return False            # служба не работает: включённую запустит проход после правил (_wg_host_up)
            if on:
                try:
                    live.restart()
                except Exception as e:  # noqa: BLE001 — не поднялась: проход скажет и попробует снова
                    log.warning("WireGuard server after a restore: %s", e)
                system.open_firewall_udp(live, sc.port)
            if old_net and old_net != str(sc.network.network):
                live.native(["sh", "-c", awgserver.drop_nat_cmd(old_net)], check=False, timeout=30)
            return on
        if not on:
            return False                # остановлен; включат — ensure поднимет его с этими файлами
        try:
            wginput.recreate()          # проход сразу создаст его заново (engine.trigger)
        except Exception as e:  # noqa: BLE001 — не убрался: проход сам пересоздаст вход с другим портом
            log.warning("WireGuard input after a restore: %s", e)
        return True

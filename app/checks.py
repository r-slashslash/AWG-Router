"""Проверка того, что вводят в панель: одна функция на каждую вещь — выход, список, правило, клиент, срок и лимит,
маскировка, личная ссылка, настройки панели, Telegram.

Эти функции зовут и обработчики API (app/api), и восстановление из резервной копии (api.backup.clean_backup_state):
правило, что можно сохранить, записано один раз. Клиентские настройки сервера (адрес, DNS, MTU, keepalive) так же
один раз проверяет users.py — для формы «Сервер» и для копии.

Неверное значение — HTTPError 400 с текстом (ключ Msg) и, где известно, полем формы: браузер выделит его.
Восстановление превращает ошибку в «err.backup_field» с путём поля в копии (backup_field), а там, где копии
прощалось и раньше (старые копии, файлы, исправленные руками), берёт значение по умолчанию (forgive)."""
from __future__ import annotations

import contextlib
import contextvars
import copy
import math
import re

from . import awgconf, config, cps, dnsaddr, dohttp, domains, groups, limits, lists, notify, protos, shaping, socksinput, srcaddr, users
from .i18n import Msg, MsgError
from .store import ID_RE, Store, new_id
from .web import HTTPError


def bad(msg, code: int = 400, field: str | None = None):
    raise HTTPError(code, msg, field)


@contextlib.contextmanager
def field(name: str):
    """Ошибка проверки внутри блока — об этом поле запроса (браузер выделит его в форме)."""
    try:
        yield
    except HTTPError as e:
        if e.field is None:
            e.field = name
        raise


def forgive(fn, default):
    """Для копии: неверное значение — значение по умолчанию, а не отказ (так копии загружались всегда)."""
    try:
        return fn()
    except (HTTPError, MsgError):
        return default


def backup_field(path: str, fn, sub: tuple = ()):
    """Для копии: ошибка проверки — «в копии неверное поле <path>» (восстановление не начинается). sub — поля
    внутри, которые называются отдельно (<path>.<поле>)."""
    try:
        return fn()
    except (HTTPError, MsgError) as e:
        f = getattr(e, "field", None)
        bad(Msg("err.backup_field", field=f"{path}.{f}" if f in sub else path))


# ------------------------------------------------------------ простые значения
def number(v) -> bool:
    """Конечное число (Infinity и NaN из JSON — нет: int() на них падает; true — не число)."""
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def flag(v, default=None) -> bool:
    """Галочка: только true/false. Через bool() строка "false" или "no" включила бы настройку (интерфейс шлёт
    bool, так ломался только запрос, собранный вручную). default — значение, когда поле не прислано (None)."""
    if v is None and default is not None:
        return default
    try:
        return users.check_flag(v)          # одна проверка галочки на панель (и на форму «Сервер», и на копию)
    except users.UserError as e:
        bad(e.msg)


def name(v, maxlen: int = 40) -> str:
    v = str(v or "").strip()
    if not v:
        bad("err.name_required")
    return v[:maxlen]


PANEL_NAME_MAX = 40


def panel_name(v) -> str:
    """Название сервера для вкладки браузера (#38): одна строка без управляющих знаков; пусто — адрес сервера."""
    if v is None:
        return ""
    if not isinstance(v, str):
        bad("err.bad_value", field="panel_name")
    v = " ".join(v.split())
    if any(ord(c) < 32 or 0x7f <= ord(c) < 0xa0 for c in v):
        bad("err.bad_value", field="panel_name")
    if len(v) > PANEL_NAME_MAX:
        bad(Msg("err.panel_name_long", max=PANEL_NAME_MAX), field="panel_name")
    return v


def rate(v) -> float | None:
    """Ограничение скорости, Мбит/с ("" / None / 0 — без ограничения)."""
    if v in (None, "", 0):
        return None
    try:
        v = float("" if v is True else v)       # true — не «1 Мбит/с»
    except (TypeError, ValueError):
        bad(Msg("err.rate", min=shaping.MIN_MBIT, max=shaping.MAX_MBIT))
    if not shaping.MIN_MBIT <= v <= shaping.MAX_MBIT:
        bad(Msg("err.rate", min=shaping.MIN_MBIT, max=shaping.MAX_MBIT))
    return round(v, 3)


# Мбит/с у выхода: ограничения скорости и ширина канала — одна проверка у API и у копии
EXIT_RATES = ("rate_down", "rate_up", "width_down", "width_up")


def rates(body: dict, prefix: str = "rate_") -> dict:
    """{rate_down, rate_up} из тела запроса — только те, что в нём есть."""
    return {k: rate(body[prefix + k[5:]]) for k in ("rate_down", "rate_up") if prefix + k[5:] in body}


def client_key(pk) -> str:
    """Открытый ключ клиента (в адресе запроса и в копии)."""
    if not isinstance(pk, str) or not awgconf.KEY_RE.match(pk):
        bad("err.bad_client_key")
    return pk


def client_id(v) -> str:
    """О каком клиенте запрос: ключ (клиент с одним устройством или его устройство) или номер «c_…» клиента из устройств (#88)."""
    return v if groups.is_cid(v) else client_key(v)


# ----------------------------------------------------------- куда идёт трафик
# Проверка копии (clean_backup_state): «Напрямую — адрес» берётся с любым адресом по записи — какие адреса есть у этого
# сервера, копия не знает; чужие адреса заменяет основным restore_state (srcaddr.normalize)
_any_addr = contextvars.ContextVar("any_addr", default=False)


@contextlib.contextmanager
def any_address():
    tok = _any_addr.set(True)
    try:
        yield
    finally:
        _any_addr.reset(tok)


def outbound(st: dict, v, allow_inherit: bool = False, ps=None) -> str:
    """Выход: direct | direct@<адрес> (1.25.0: «Напрямую» с исходящего адреса — system или один из дополнительных) |
    block | up:<id> существующего выхода (у клиента ещё inherit — «как у всех»). «Напрямую — основной адрес» — просто
    direct (srcaddr.fold): так он переезжает вместе с основным. ps — клиентам каких протоколов (None — всех): у каждого
    протокола основной адрес свой."""
    if not isinstance(v, str):
        bad("err.bad_outbound")
    if v in ("direct", "block") or (allow_inherit and v == "inherit"):
        return v
    if v.startswith(srcaddr.PFX):
        a = v[len(srcaddr.PFX):]
        if _any_addr.get() and srcaddr.valid(a):
            return v
        if a == srcaddr.SYSTEM or a in srcaddr.out_hosts(st):
            return srcaddr.fold(st, v, ps)
        bad(Msg("err.unknown_address", value=a[:60]))
    if v.startswith("up:") and Store.upstream(st, v[3:]):
        return v
    bad("err.unknown_outbound")         # без внутреннего номера (up:uaa7a3d) — человеку он ничего не говорит


def bind(st: dict, v) -> str:
    """С какого исходящего адреса выход подключается к своему серверу («Подключаться с адреса», 1.25.0): "" —
    основной (AmneziaWG: подключения самого сервера — с него), "system" или один из дополнительных. Основной записывается
    пустым: он переезжает вместе с основным."""
    if v in (None, ""):
        return ""
    if not isinstance(v, str) or not srcaddr.valid(v):
        bad("err.bad_value")
    if not _any_addr.get() and v != srcaddr.SYSTEM and v not in srcaddr.out_hosts(st):
        bad(Msg("err.unknown_address", value=v[:60]))
    return "" if not _any_addr.get() and srcaddr.fold(st, srcaddr.PFX + v, ["awg"]) == "direct" else v


def spare(v, pc) -> str:
    """«Запасной адрес сервера» выхода AmneziaWG или WireGuard (#70): "" — нет. У SOCKS5 и обратного выхода его не бывает."""
    if v in (None, "") or pc.kind != "awg" or not pc.endpoint:     # и у обратного выхода (PR #71): его сервер звонит сам
        return ""
    if not isinstance(v, str):
        bad("ex.bad_spare")
    try:
        awgconf.spare_endpoint(v, "1")
    except awgconf.ConfigError as e:
        bad(e.msg)
    return v.strip()


def dial(v, v6: bool = True) -> str:
    """Сервер сам звонит клиенту (сторона B обратного выхода, PR #71; этап 3.1, часть 6б): "" — нет, иначе «IP или имя и порт» →
    «ip:порт», «[v6]:порт» или «имя:порт» (одна запись у панели, API и копии). v6=False — IPv6 на этом сервере не работает (режим
    контейнера: у сети Docker входа его нет; хост без публичного IPv6) — отказ у поля, а не звонок в никуда."""
    if v in (None, ""):
        return ""
    if not isinstance(v, str):
        bad("cl.bad_dial")
    try:
        host, port = awgconf.dial_endpoint(v)
    except awgconf.ConfigError as e:
        bad(e.msg)
    if not v6 and ":" in host:
        bad(Msg("srv.dns_v6", value=host))
    return awgconf.hostport(host, port)


def own_src(st: dict, v) -> str:
    """С какого адреса выходит сам сервер (обновления, списки, сертификат; 1.25.0): "" — как в системе, иначе один из
    дополнительных исходящих адресов."""
    if v in (None, ""):
        return ""
    if not isinstance(v, str) or v not in srcaddr.out_hosts(st):
        bad(Msg("err.unknown_address", value=str(v)[:60]))
    return v


def rules(st: dict, rules, self_dns=None, look=None) -> list[dict]:
    """Правила «списки → выход» (общие и клиента). self_dns — адрес (или адреса: у каждого протокола свой, этап 2.3, часть
    1в), на котором слушает DNS на сервере: свой DNS
    правила с ним бесполезен (DNS на сервере не спрашивает сам себя, имена ушли бы к общим серверам), поэтому
    при сохранении из панели он не принимается; копии и выходы проверяют без него, как до 1.22.0. look — при
    сохранении из панели: имена шифрованных серверов своего DNS должны разбираться тем путём, которым пойдёт правило
    (Engine.dns_names_check) — иначе ошибка у поля, а не правило, чьи сайты молча не открываются."""
    if not isinstance(rules, list) or len(rules) > config.MAX_RULES:
        bad("err.bad_rules")
    selfs = {self_dns} if isinstance(self_dns, str) else {a for a in self_dns or () if isinstance(a, str)}
    out, ids_seen = [], set()
    for i, r in enumerate(rules):
        if not isinstance(r, dict):
            bad("err.bad_rules")
        ls = r.get("lists") or []
        if not isinstance(ls, list) or not ls:
            bad("err.rule_no_lists")
        for lid in ls:
            if not Store.lst(st, lid):
                bad(Msg("err.unknown_list", id=lid))
        with field(f"rule_protos_{i}"):
            ps = rule_protos(r.get("protos"))
        to = outbound(st, r.get("outbound"), ps=ps)
        # списки доменов и списки сетей в одном правиле не смешиваются: домены sniproxy.py
        # проверяет раньше правил по адресам (по имени в начале соединения), выход — любой
        if len({Store.lst(st, lid)["kind"] == "domains" for lid in ls}) > 1:
            bad("err.rule_mixed_domains")
        rid = r.get("id") if isinstance(r.get("id"), str) and ID_RE.match(r.get("id", "")) else new_id("r_")
        if rid in ids_seen:             # по id — трафик, лимит и «для кого» правила (protos.to_disk): у двух правил он свой
            rid = new_id("r_")
        ids_seen.add(rid)
        out.append({"id": rid, "lists": list(dict.fromkeys(ls)),
                    "outbound": to,
                    "enabled": flag(r.get("enabled"), True),     # "false" строкой — не «включено»
                    "comment": str(r.get("comment") or "")[:80]})
        # «Для клиентов» (этап 3.1, Р14): поле — только когда правило не для всех; у своих правил клиента его нет (client_policy)
        if ps is not None:
            out[-1]["protos"] = ps
        # балансировка в правиле (1.24.0, #53): выходы группы и куда трафик, когда не работает ни один. Поле пишется,
        # только если задано; outbound — первый выход группы: панель до 1.24.0 поведёт правило через него
        out[-1].update(group(st, r, (f"rule_balance_{i}", f"rule_balance_fb_{i}"), ps))
        # месячный лимит правила (1.24.0): как у выхода — что делать, когда исчерпан; отметки событий — месяц
        with field(f"rule_quota_{i}"):
            q = quota_gb(r.get("quota_gb")) if "quota_gb" in r else quota(r.get("quota"))
        if q:
            with field(f"rule_quota_action_{i}"):
                qa = quota_action(st, r.get("quota_action"), None, ps)
            out[-1].update(quota=q, quota_action=qa)
            for k in ("quota_hit", "quota_warned"):
                if isinstance(r.get(k), str) and re.match(r"^\d{4}-\d{2}\Z", r[k]):
                    out[-1][k] = r[k]
        # ограничение скорости правила (1.24.0): на всех его клиентов вместе, Мбит/с; поле — только если задано
        for k in ("rate_down", "rate_up"):
            with field(f"rule_{k}_{i}"):
                v = rate(r.get(k))
            if v:
                out[-1][k] = v
        # свой DNS — только у правила по сайтам (адрес сайта из списка сетей до ответа DNS не известен);
        # поле пишется, только если задано: состояние и копии без него — как до 1.22.0
        if Store.lst(st, ls[0])["kind"] == "domains":
            with field(f"rule_dns_{i}"):
                dns = rule_dns(r.get("dns"))
                hit = next((a for e in dns if (a := dnsaddr.address(e)) in selfs), None)
                if hit:
                    bad(Msg("err.rule_dns_self", value=hit))
                dns_names_known(dns, look, out[-1]["outbound"], st)
            if dns:
                out[-1]["dns"] = dns
    return out


def group(st: dict, r: dict, fields: tuple[str, str], ps=None) -> dict:
    """Балансировка правила (1.24.0) или клиента (#93): {"outbound": первый выход, "balance", "balance_fb"}; не задана — {}. fields —
    имена полей для ошибки: выходы и «Если все выходы недоступны»."""
    bal = r.get("balance")
    if bal in (None, "", []):
        return {}
    with field(fields[0]):
        if not isinstance(bal, list) or len(bal) > config.MAX_UPSTREAMS or not all(isinstance(x, str) for x in bal):
            bad("err.bad_value")
        ids = [outbound(st, "up:" + x)[3:] for x in dict.fromkeys(bal)]
    with field(fields[1]):
        fb = outbound(st, r.get("balance_fb") or "block", ps=ps)
    return {"outbound": "up:" + ids[0], "balance": ids, "balance_fb": fb}


RULE_DNS_MAX = 2


def rule_dns(v) -> list[str]:
    """Свой DNS правила по сайтам: до двух записей — списком или строкой (через запятую или пробел): IPv4 (обычный DNS),
    «https://…» (DoH) или «tls://…» (DoT, 1.25.0; dnsaddr); пусто — []."""
    try:
        return dnsaddr.entries(v)
    except dnsaddr.DnsAddrError as e:
        bad(Msg("err.rule_dns_many", n=RULE_DNS_MAX) if e.why == "many" else Msg("err.rule_dns_bad", value=e.value))


def dns_names_known(entries, look, out: str = "direct", st: dict | None = None) -> None:
    """Сохранение из панели: имя шифрованного DNS, у которого нет адреса, — ошибка. look(имена, выход) ищет их тем путём,
    которым пойдёт правило (Engine.dns_names_check: через выход — через выход). Имена, которые уже стоят в правилах
    (st), не проверяются: сохранение правил (включить, переставить) не ждёт поиска."""
    if look and any(map(dnsaddr.is_h3, entries)) and not dohttp.h3_supported():
        bad(Msg("err.h3_unsupported"))         # OpenSSL панели без QUIC: «h3://» не ответил бы никогда
    have = {n for r in dnsaddr.rules_of(st) for n in dnsaddr.names(r.get("dns"))} if st else set()
    names = [n for n in dnsaddr.names(entries) if n not in have]
    if look and names:
        got = look(names, out)
        for n in names:
            if n not in got:
                bad(Msg("err.dns_name", name=n))


def rule_protos(v) -> list[str] | None:
    """«Для клиентов» общего правила (этап 3.1, Р14): протоколы в порядке protos.PROTOS; None — для всех (поля нет или названы
    все): такое правило действует и для протокола, который появится позже. Ни одного — отказ."""
    if v is None:
        return None
    if not isinstance(v, list) or any(p not in protos.PROTOS for p in v):
        bad("err.bad_value")
    if not v:
        bad("err.rule_protos")
    out = [p for p in protos.PROTOS if p in v]
    return None if len(out) == len(protos.PROTOS) else out


def route(st: dict, v, proto: str) -> dict:
    """«По умолчанию» протокола (этап 3.1, Р16): {"default", "balance"?} — те же проверки, что у routing.default и
    routing.balance AmneziaWG."""
    if not isinstance(v, dict):
        bad("err.bad_value")
    out = {"default": outbound(st, v.get("default"), ps=[proto])}
    if v.get("balance") is not None:
        out["balance"] = balance(st, v["balance"])
    return out


def balance(st: dict, b) -> dict:
    """Балансировка: {"on": bool, "skip": [id выходов, которые в ней не участвуют]}; у выключенной — и "fb", её «Если все выходы
    недоступны» (protos.keep_fb), чтобы вернуть её такой же. Выхода или адреса из fb больше нет — «Блокировать»: мимо выходов
    возвращённая балансировка не поведёт."""
    if not isinstance(b, dict) or not isinstance(b.get("skip", []), list):
        bad("err.bad_value")
    skip = [x for x in dict.fromkeys(x for x in b.get("skip") or [] if isinstance(x, str)) if Store.upstream(st, x)]
    on = flag(b.get("on"), False)
    fb = {"fb": forgive(lambda: outbound(st, b["fb"]), "block")} if not on and "fb" in b else {}
    return {"on": on, "skip": skip, **fb}


def strict(v) -> bool | None:
    """«Блокировать, если правила по доменам не работают» (routing.strict): true/false, None — не задано."""
    if v is not None and not isinstance(v, bool):
        bad("err.bad_value")
    return v


# ------------------------------------------------------------------- выход
QUOTA_MAX = 1_000_000 * limits.GB       # лимит трафика выхода и клиента: не больше миллиона ГБ


def quota(v) -> int | None:
    """Лимит трафика в байтах (выхода и клиента). None — без лимита."""
    if v is None:
        return None
    if not number(v) or not 0 < v <= QUOTA_MAX:
        bad("err.quota")
    return int(v)


def quota_gb(v) -> int | None:
    """Лимит из формы, в ГБ ("" / None — без лимита) → байты."""
    if v in (None, ""):
        return None
    try:
        v = float("" if v is True else v)       # true — не «1 ГБ»
    except (TypeError, ValueError):
        bad("err.quota")
    if not math.isfinite(v) or v <= 0:
        bad("err.quota")
    return quota(v * limits.GB)


def exit_id(st: dict, uid) -> str:
    """id выхода из копии: короткое имя (оно попадает в имена интерфейсов и наборов nftables), не занятое."""
    if not isinstance(uid, str) or not ID_RE.match(uid) or Store.upstream(st, uid):
        bad("err.bad_value")
    return uid


def exit_num(st: dict, num) -> int:
    """Номер выхода из копии (awgr<номер>, метка и таблица маршрутов): 1 … MAX_UPSTREAMS, не занятый."""
    if not isinstance(num, int) or isinstance(num, bool) or not 1 <= num <= config.MAX_UPSTREAMS \
            or any(x["num"] == num for x in st["upstreams"]):
        bad("err.bad_value")
    return num


def exit_config(text, strict: bool = False) -> awgconf.UpstreamConf:
    """Конфиг выхода: AmneziaWG (.conf, vpn://) или socks5://. strict — из окна выхода: незнакомая awg строка — ошибка
    у поля (из копии — как раньше)."""
    try:
        return awgconf.parse_upstream(str(text or ""), strict)
    except awgconf.ConfigError as e:
        # ошибка прокси — о полях SOCKS5, а не обо всех полях окна сразу (П65)
        bad(e.msg, field="socks" if getattr(e.msg, "key", "").startswith("cfg.socks") else "config")


def fallback_loops(st: dict, uid: str, fb: str) -> bool:
    """Резерв выхода uid по цепочке резервов возвращается к нему же (A → B → A): когда все в цепочке лежат,
    клиенты получили бы «блок» (resolve обрывает цепочку), а человек ждал бы «напрямую»."""
    seen = set()
    while fb.startswith("up:") and fb not in seen:
        if fb == "up:" + uid:
            return True
        seen.add(fb)
        u = Store.upstream(st, fb[3:])
        fb = (u or {}).get("fallback") or "direct"
    return False


def fallback(st: dict, uid: str | None, v, loops_ok: bool = False) -> str:
    """Резервный выход: не сам выход и не круг резервов (loops_ok — круги разрывает вызывающий, см. копию)."""
    fb = outbound(st, v)
    if uid and fb == "up:" + uid:
        bad("err.fallback_self")
    if uid and not loops_ok and fallback_loops(st, uid, fb):
        bad("err.fallback_loop")
    return fb


def quota_action(st: dict, v, uid: str | None, ps=None) -> str:
    """Что делать при исчерпании квоты: 'notify' или выход (direct / block / up:<id>, не сам)."""
    if v in (None, "", "notify"):
        return "notify"
    out = outbound(st, v, ps=ps)
    if uid and out == "up:" + uid:
        bad("err.quota_self")
    return out


def quic(v) -> bool:
    """Галочка «Пропускать QUIC» выхода SOCKS5."""
    if not isinstance(v, bool):
        bad("err.bad_value")
    return v


MONTH_RE = re.compile(r"^\d{4}-\d{2}\Z")


def month(v) -> str | None:
    """Месяц «2026-11» (отметки «квота кончилась», «предупредили»), иначе None."""
    return v if isinstance(v, str) and MONTH_RE.match(v) else None


# ------------------------------------------------------------------ список
LIST_KINDS = ("country", "asn", "url", "manual", "domains")
LIST_TEXT_MAX = 2_000_000


def list_fields(body: dict, existing: dict | None = None) -> dict:
    """Вид, текст и название списка ({kind, source, name}); existing — список, который правят. Правка без поля
    «name» (только текст) оставляет прежнее название, а не отказывает «нужно название»."""
    if existing and "name" not in body and existing.get("name"):
        body = {**body, "name": existing["name"]}
    kind = body.get("kind", existing["kind"] if existing else None)
    if kind not in LIST_KINDS:
        bad("err.list_kind")
    src = str(body.get("source", existing["source"] if existing else "")).strip()
    if kind == "country":
        src = src.lower()
        if not re.match(r"^[a-z]{2}\Z", src):
            bad("err.country_code")
        return {"kind": kind, "source": src, "name": str(body.get("name") or "")[:40]}
    elif kind == "asn":
        asns = lists.parse_asns(src)
        if not asns:
            bad("err.asn_format")
        src = " ".join(f"AS{a}" for a in asns)
        nm = body.get("name") or src
    elif kind == "domains":
        if len(src) > LIST_TEXT_MAX:
            bad("err.list_too_big")
        urls, text = domains.split_source(src)
        found = domains.parse(text)
        if not urls and not found:
            bad("err.no_domains")
        src = domains.one_per_line(src)
        # без названия — первый домен (или сайт первой ссылки)
        nm = body.get("name") or (found[0] if found else urls[0].split("/")[2])[:40]
    elif kind == "url":
        urls = domains.links(src)
        if not urls or not all(map(domains.is_url, urls)):
            bad("err.urls")
        src = "\n".join(urls)                # 1.26.0 делит их только пробелом и переводом строки
        nm = body.get("name")
    else:
        if len(src) > LIST_TEXT_MAX:
            bad("err.list_too_big")
        if not lists.parse_cidrs(src):
            bad("err.only_v6" if lists.count_ipv6(src) else "err.no_cidr")
        nm = body.get("name")
    return {"kind": kind, "source": src, "name": name(nm)}


def list_id(st: dict, lid, fields: dict) -> str:
    """id списка из копии: короткое имя (оно попадает в имена наборов nftables и файлов), не занятое; у страны
    id — код страны."""
    if not isinstance(lid, str) or not ID_RE.match(lid) or Store.lst(st, lid):
        bad("err.bad_value")
    if fields["kind"] == "country" and fields["source"] != lid:
        bad("err.bad_value")
    return lid


# ------------------------------------------------------------------ клиент
CLIENT_WAY = ("outbound", "balance", "balance_fb")


def client_policy(st: dict, body: dict, self_dns=None, look=None, old: dict | None = None) -> dict:
    """Куда идёт клиент: выход («как у всех» — inherit) или своя балансировка (#93: "balance" и "balance_fb", как у правила; тогда
    outbound — первый из её выходов), свои правила или общие, заметка. old — его запись сейчас (запрос из панели): чего в запросе нет,
    остаётся как было и не перепроверяется (Я1а.05); копия — без неё, там «поля нет» — «как у всех»."""
    old = old or {}
    mode = body.get("rules_mode", old.get("rules_mode", "inherit"))
    if mode not in ("inherit", "custom"):
        bad("err.bad_value")
    if old and not any(k in body for k in CLIENT_WAY):
        way = {k: old[k] for k in CLIENT_WAY if k in old}
    else:                                       # прислали один выход — балансировки больше нет; её одну — остальное прежнее
        want = body if "outbound" in body else {**old, **body}
        way = group(st, want, ("balance", "balance_fb")) or {"outbound": outbound(st, want.get("outbound", "inherit"), allow_inherit=True)}
    if mode != "custom":
        own = []
    elif "rules" in body or not old:
        own = rules(st, body.get("rules") or [], self_dns, look)
    else:
        own = old.get("rules") or []
    return {"outbound": "inherit", **way, "rules_mode": mode,
            # «для кого» — только у общих правил: у клиента один протокол (Р14)
            "rules": [{k: x for k, x in r.items() if k != "protos"} for r in own],
            "note": str((body if "note" in body else old).get("note") or "")[:120]}


# --------------------------------------------------------- срок и лимит клиента
def expires(v) -> int | None:
    """Срок клиента (unix-время): 0 и меньше — без срока; позже limits.EXPIRES_MAX дату не перевести в текст."""
    if v is None:
        return None
    if isinstance(v, bool):                # true — не «1 января 1970»
        bad("err.bad_value")
    try:
        v = int(v)
    except (TypeError, ValueError, OverflowError):
        bad("err.bad_value")
    if v <= 0:
        return None
    if v > limits.EXPIRES_MAX:
        bad("err.bad_value")
    return v


def period(v) -> str:
    """За какой срок считается лимит клиента: month | total."""
    v = v or "month"
    if v not in ("month", "total"):
        bad("err.bad_value")
    return v


QUOTA_KEY_RE = re.compile(r"^(\d{4}-\d{2}|total)\Z")


def quota_key(v) -> str | None:
    """Отметка лимита клиента: месяц «2026-11» или total, иначе None."""
    return v if isinstance(v, str) and QUOTA_KEY_RE.match(v) else None


# ---------------------------------------------------- маскировка I1–I5 клиента
def cps_entry(preset, values=None) -> dict | None:
    """Маскировка клиента: "server" (как на сервере — своей записи нет, None) | имя шаблона | "custom" + I1–I5."""
    p = preset or "server"
    if p not in (*cps.PRESETS, "custom", "server"):
        bad("err.bad_value")
    if p == "custom":
        if values is not None and not isinstance(values, dict):
            bad("err.bad_value")                                       # раньше — ошибка 500
        try:
            return {"preset": "custom", "values": cps.validate(values or {})}
        except cps.CPSError as e:
            bad(e.msg)
    return None if p == "server" else {"preset": p}


# ----------------------------------------------- свой адрес клиента, ссылка
HOST_RE = re.compile(r"[A-Za-z0-9.\-:]{1,253}")     # адрес сервера в копии: IPv4, IPv6 или домен
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,40}\Z")    # личная ссылка клиента /s/<токен>
HOSTNAME_RE = re.compile(r"(?=.{1,253}\Z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")    # домен (адрес панели, «Проверка маршрута»)


def host_text(v) -> str:
    """Адрес сервера из копии: IPv4, IPv6 или домен одной строкой (есть ли он у этого сервера, решает restore_state)."""
    if not isinstance(v, str) or not HOST_RE.fullmatch(v):
        bad("err.bad_value")
    return v


def client_host(v, choices) -> str:
    """Свой адрес сервера в конфиге клиента: пусто — как у всех, иначе один из choices (host_choices, #37)."""
    if v is None or v == "":
        return ""
    if not isinstance(v, str) or v not in choices:
        bad("err.bad_value")
    return v


def link_host(v, here=None) -> str:
    """«Адрес в ссылке» пользователя SOCKS5 при одной «Из локальной сети» (этап 3.2, часть 5; Р28): адрес из локальной сети сервера
    или 127.0.0.1. here — какие у сервера есть сейчас (API); у копии их не спрашивают: нет такого здесь — действует 127.0.0.1."""
    if not isinstance(v, str) or "%" in v or not socksinput.is_local(v) or (here is not None and v not in here):
        bad("err.bad_value")
    return v


# ---------------------------------------------------------- настройки панели
def list_update_hours(v) -> int:
    """Как часто обновлять списки, часов (1 … 30 суток)."""
    if isinstance(v, bool):                       # true — не «1 час»
        bad("err.hours")
    try:
        return max(1, min(int(v), 24 * 30))
    except (TypeError, ValueError, OverflowError):
        bad("err.hours")


def on_stop(v) -> str:
    """Что делать с правилами, когда панель останавливается: keep | restore."""
    if v not in ("keep", "restore"):
        bad("err.bad_value")
    return v


def shaping_limits(sh, strict: bool = False) -> dict:
    """Общее ограничение скорости сервера {down, up}: только заданные. strict (запрос API) — чужой ключ отвергается: с опечаткой в
    имени лимит молча снимался (Ч2б.01); в копии лишнее, как и везде в ней, пропускается."""
    if not isinstance(sh, dict) or strict and set(sh) - {"down", "up"}:
        bad("err.bad_value")
    v = {k: rate(sh.get(k)) for k in ("down", "up")}
    return {k: x for k, x in v.items() if x}


# ------------------------------------------------------------------ вход SOCKS5 (С28; этап 2.4, часть 4)
SOCKS_LOGIN_RE = re.compile(r"[A-Za-z0-9._-]{1,32}")
# пароль, вписанный руками: 8–64 видимых знака ASCII — ни пробела, ни перевода строки (строка Password в файле панели и строка
# socks5:// — одной строкой), ни букв других алфавитов (приложения кодируют их по-разному — пароль «не подходит»)
SOCKS_PASSWORD_RE = re.compile(r"[!-~]{8,64}")


def socks_login(v) -> str:
    """Свой логин пользователя SOCKS5 (С28): латиница, цифры, «.», «_», «-», до 32 знаков. Одна проверка — у API и копии."""
    if not isinstance(v, str) or not SOCKS_LOGIN_RE.fullmatch(v):
        bad("err.socks_login")
    return v


def socks_password(v) -> str:
    """Свой пароль пользователя SOCKS5 (С28): 8–64 видимых знака без пробелов и перевода строки."""
    if not isinstance(v, str) or not SOCKS_PASSWORD_RE.fullmatch(v):
        bad("err.socks_password")
    return v


# ------------------------------------------------------------------ Telegram
TG_TOKEN_RE = re.compile(r"^[0-9]{5,15}:[A-Za-z0-9_-]{30,60}\Z")
TG_CHAT_RE = re.compile(r"^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})\Z")


def telegram(st: dict, base: dict, body: dict, backup: bool = False) -> dict:
    """Настройки Telegram: body поверх base. Из формы base — сохранённые (пустой токен — оставить прежний), из копии —
    notify.defaults(). Копия прощает непонятный язык, период копий и галочки (остаётся base) и выключает уведомления
    и управление без токена и чата или управление из чата по @имени; форма на это отвечает ошибкой (put_telegram).
    Неверный пароль копий не прощается и в копии: без него копии в Telegram пошли бы без шифрования."""
    c = copy.deepcopy(base)
    soft = (lambda fn, key: forgive(fn, c[key])) if backup else (lambda fn, key: fn())
    tok = str(body.get("token") or "").strip()
    if tok:
        if not TG_TOKEN_RE.match(tok):
            bad("err.tg_token", field="token")
        c["token"] = tok
    if "chat_id" in body:
        chat = str(body.get("chat_id") or "").strip()
        if chat and not TG_CHAT_RE.match(chat):
            bad("err.tg_chat", field="chat_id")
        c["chat_id"] = chat
    if "lang" in body:
        c["lang"] = soft(lambda: body["lang"] if isinstance(body["lang"], str) and body["lang"] in notify.LANGS
                         else bad("err.bad_value"), "lang")
    if "via" in body:
        with field("via"):
            via = outbound(st, (body["via"] or "direct") if backup else body["via"], ps=("awg",))
            if via == "block":
                bad("err.bad_value")
        c["via"] = via
    ev = body.get("events")
    if isinstance(ev, dict):
        one = (lambda k: forgive(lambda: flag(ev[k]), c["events"].get(k, True))) if backup else (lambda k: flag(ev[k]))
        c["events"] = {k: one(k) if k in ev else c["events"].get(k, k not in notify.OFF_KINDS) for k in notify.KINDS}
    for k in ("enabled", "control", "clients", "client_notify", "fallback"):
        if k in body:
            c[k] = soft(lambda: flag(body[k]), k)
    if "backup" in body:
        c["backup"] = soft(lambda: body["backup"] if isinstance(body["backup"], str)
                           and body["backup"] in notify.BACKUP_PERIODS else bad("err.bad_value"), "backup")
    pw = str(body.get("backup_pw") or "")
    if pw:
        if not 8 <= len(pw) <= 128:
            bad("err.backup_pw", field="backup_pw")
        c["backup_pw"] = pw
    if body.get("backup_pw_clear"):
        c["backup_pw"] = ""
    if backup:
        ready = bool(c["token"] and c["chat_id"])
        c["enabled"] = c["enabled"] and bool(c["token"])     # бот только для клиентов работает и без чата
        # @имя можно освободить и занять другому: управление — только из чата с числовым ID
        c["control"] = c["control"] and ready and not c["chat_id"].startswith("@")
    return c

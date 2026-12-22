"""Обратные выходы (PR #71; этап 3.1, часть 6а — сторона A): выход, к которому подключается сам его сервер B — в конфиге выхода
`ListenPort` и нет `Endpoint`, этот сервер ждёт звонка. Здесь — то, что о таком выходе знают разные части панели:
* его порт: одна проверка портов на всё (порт сервера протокола не может быть его портом и наоборот — wginput.port_problem
  через EXIT_PORTS) и правило INPUT на хосте (сокет туннеля — в сети хоста в обоих режимах: engine.tunnels._start_up);
* как его видит прежний выпуск (state.json и копия): 1.26.0 такой конфиг не разберёт — выход сломан, его клиенты пошли бы на резерв
  (по умолчанию «Напрямую», мимо выхода), а копию с ним он не восстановил бы целиком. На диске у таких мест резерв — «Блокировать», а у
  конфига Endpoint — 127.0.0.1 (to_disk); настоящие — рядом, в settings (from_disk возвращает их, если в прежнем выпуске их не меняли);
* что убрать, когда панель уходит (откат, удаление): правило INPUT и в режиме хоста — сами туннели (leave_host)."""
from __future__ import annotations

import copy
import re

from . import awgconf, socksbox

FW_TAG = "awgr-rexit"                   # пометка правил INPUT порта обратных выходов (socksbox — свой, awgr-socks)
FW_COMMENT = FW_TAG + "-udp"
KEEP = "rexit_keep"                     # settings: настоящие резервы мест, которые на диске для прежнего выпуска — «Блокировать»


def listen_port(u: dict, parsed=None) -> int:
    """Порт обратного выхода (ListenPort без Endpoint); 0 — выход обычный, SOCKS5 или конфиг не разбирается."""
    try:
        pc = parsed(u) if parsed else awgconf.parse_upstream(u.get("config") or "")
    except (awgconf.ConfigError, TypeError, AttributeError):
        return 0
    return pc.listen_port if pc.kind == "awg" and not pc.endpoint else 0


def ports(st: dict, parsed=None, skip: str | None = None) -> dict[int, str]:
    """{порт: id выхода} всех обратных выходов — и выключенных: включат — порт должен быть свободен. skip — кроме этого выхода."""
    out = {}
    for u in st.get("upstreams") or ():
        if isinstance(u, dict) and u.get("id") != skip and (p := listen_port(u, parsed)):
            out.setdefault(p, u.get("id"))
    return out


# ------------------------------------------------------------------ правило INPUT на хосте
def fw_rules(ps) -> dict[str, list[str]]:
    """Правила INPUT портов (без «-I INPUT»): UDP всем — чужим ответит только WireGuard с ключом B, маскировку держит сам туннель."""
    rule = [f"-p udp --dport {d} -m comment --comment {FW_COMMENT} -j ACCEPT" for d in socksbox._spans(ps)]
    return {"iptables": rule, "ip6tables": list(rule)}


def fw_sync(ps, native=None) -> list[str]:
    """Правила INPUT портов обратных выходов — по факту, после запретов по адресу отправителя и раньше общих отказов (как у порта
    SOCKS5: socksbox._fw_spot); портов нет — прочь. → что сделано, строками; отказ — socksbox.FW_FAILED."""
    ps = sorted({int(p) for p in ps})
    if not ps:
        return fw_drop(native)
    return socksbox._fw_input(native or socksbox._host_native(), ps[0], {}, udp=tuple(ps[1:]), want=fw_rules(ps), tag=FW_TAG,
                              tcp=False)


def fw_drop(native=None, timeout: int = 30) -> list[str]:
    """Правила INPUT обратных выходов прочь (любой порт: прежний мог остаться от оборванной правки). → что сделано, строками."""
    try:
        out = (native or socksbox._host_native())(["sh", "-c", socksbox._fw_drop_script(FW_TAG)], check=False,
                                                timeout=timeout).stdout or ""
    except Exception as e:  # noqa: BLE001 — порт без туннеля и так никого не ждёт
        return [f"the INPUT rules of reverse exits could not be checked: {e}"]
    return ["the INPUT rules of reverse exits are removed"] if "AWGR_FW_DEL" in out else []


def leave_host(t, st: dict) -> list[str]:
    """Режим хоста, панель уходит (откат ниже 1.27.0, удаление): туннели обратных выходов — в ядре, панель уже не придёт, а прежняя
    версия их конфиг не разберёт и не уберёт: порт ждал бы звонка до перезагрузки. Их туннели и правило INPUT прочь."""
    from . import config
    done = []
    for u in st.get("upstreams") or ():
        if isinstance(u, dict) and isinstance(u.get("num"), int) and listen_port(u):
            t.ns(["ip", "link", "del", f"{config.IFACE_PREFIX}{u['num']}"], check=False)
            done.append(f"the tunnel of the reverse exit {u.get('name') or u['num']} is removed")
    return done + fw_drop()


# ------------------------------------------------------------------ звонок в ответ после перезапуска
# Сервер B, у которого сеанс с прежним туннелем, шлёт keepalive в пустоту: новый туннель этого сеанса не знает, а новое рукопожатие B
# начнёт, только когда его ключу 120 с (а то и 180), — столько выход «не на связи» после каждого перезапуска (обновление, правка,
# перезапуск панели). Туннель, который знает, откуда B звонил в последний раз, сам стучится туда: адрес — в конфиг туннеля, а
# keepalive у туннелей выходов есть всегда (awgconf) — он и уходит, как только интерфейс поднят. NAT у B держит этот путь его же
# keepalive. B переехал — стук в пустоту, и его звонок снова учит адрес (как и без этого).
_SEEN_RE = re.compile(r"(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.]{2,45}\]):[0-9]{1,5}\Z")


def seen_ok(ep) -> bool:
    """Адрес B из `show dump` (адрес:порт, IPv6 — в скобках); «(none)», мусор — нет."""
    return isinstance(ep, str) and bool(_SEEN_RE.fullmatch(ep)) and 0 < int(ep.rsplit(":", 1)[1]) < 65536


def dial_back(setconf: str, ep) -> str:
    """Текст setconf туннеля обратного выхода со стуком на ep: Endpoint — в [Peer]."""
    if not seen_ok(ep):
        return setconf
    lines = setconf.split("\n")
    for i, ln in enumerate(lines):
        if ln.strip().lower() == "[peer]":
            lines.insert(i + 1, f"Endpoint = {ep}")
            break
    return "\n".join(lines)


# ------------------------------------------------------------------ прежний выпуск
def _reverse(st: dict) -> set[str]:
    return {u["id"] for u in st.get("upstreams") or () if isinstance(u, dict) and isinstance(u.get("id"), str) and listen_port(u)}


def _bal_rules(st: dict):
    """Правила с балансировкой — общие и свои правила клиентов: (место, правило)."""
    for r in (st.get("routing") or {}).get("rules") or ():
        yield "", r
    for pk, cp in (st.get("clients") or {}).items():
        for r in (cp.get("rules") or ()) if isinstance(cp, dict) else ():
            yield pk, r


def to_disk(st: dict) -> dict:
    """Состояние для state.json и копии: резерв обратного выхода — «Блокировать»; так же резерв балансировки «По умолчанию» и
    правила, когда все её выходы — обратные (прежний выпуск ни одного не запустит). Настоящие — в settings[KEEP]. Обратных выходов
    нет — то же самое состояние, без копии."""
    rev = _reverse(st)
    if not rev:
        return st
    out = copy.deepcopy(st)
    keep: dict = {"up": {}, "bal": {}, "cfg": {}}
    for u in out["upstreams"]:
        if isinstance(u, dict) and u.get("id") in rev:
            keep["up"][u["id"]] = u.get("fallback")             # None — поля не было: «Напрямую», как всегда
            u["fallback"] = "block"
            # копию с конфигом, которого прежний выпуск не разберёт, он не восстановит целиком (err.backup_field): Endpoint на себя
            # же — разберёт, туннель «не отвечает», и его клиенты на резерве «Блокировать»
            keep["cfg"][u["id"]] = u["config"]
            u["config"] = _nowhere(u["config"], listen_port(u, None) or 1)
    r = out.get("routing") if isinstance(out.get("routing"), dict) else {}
    b = r.get("balance") if isinstance(r.get("balance"), dict) else {}
    if b.get("on"):
        skip = set(b.get("skip") or ())
        on = {u["id"] for u in out["upstreams"] if isinstance(u, dict) and u.get("id") not in skip and u.get("enabled", True)}
        if on and on <= rev and isinstance(r.get("default"), str):
            keep["default"] = r["default"]
            r["default"] = "block"
    for where, rr in _bal_rules(out):
        ids = rr.get("balance") if isinstance(rr, dict) else None
        if isinstance(ids, list) and ids and set(ids) <= rev and isinstance(rr.get("id"), str):
            keep["bal"][f"{where}|{rr['id']}"] = rr.get("balance_fb")
            rr["balance_fb"] = "block"
    out.setdefault("settings", {})[KEEP] = keep
    return out


def marked(st: dict) -> bool:
    s = st.get("settings") if isinstance(st, dict) else None
    return isinstance(s, dict) and KEEP in s


def from_disk(st: dict) -> dict:
    """Обратно (в том же состоянии): настоящие резервы — на место, если на диске там всё ещё «Блокировать» (в прежнем выпуске их не
    меняли; поменяли — его выбор и остаётся)."""
    if not marked(st):
        return st
    keep = st["settings"].pop(KEEP)
    if not isinstance(keep, dict):
        return st
    up = keep.get("up") if isinstance(keep.get("up"), dict) else {}
    cfg = keep.get("cfg") if isinstance(keep.get("cfg"), dict) else {}
    for u in st.get("upstreams") or ():
        if not isinstance(u, dict):
            continue
        was = cfg.get(u.get("id"))
        if isinstance(was, str) and listen_port({"config": was}) and u.get("config") == _nowhere(was, listen_port({"config": was})):
            u["config"] = was
        if u.get("id") in up and u.get("fallback") == "block":
            _put(u, "fallback", up[u["id"]])
    r = st.get("routing") if isinstance(st.get("routing"), dict) else {}
    if isinstance(keep.get("default"), str) and keep["default"] and r.get("default") == "block":
        r["default"] = keep["default"]
    bal = keep.get("bal") if isinstance(keep.get("bal"), dict) else {}
    for where, rr in _bal_rules(st):
        k = f"{where}|{rr.get('id')}" if isinstance(rr, dict) else None
        if k in bal and rr.get("balance_fb") == "block":
            _put(rr, "balance_fb", bal[k])
    return st


def _nowhere(conf: str, port: int) -> str:
    """Конфиг обратного выхода для прежнего выпуска: Endpoint — 127.0.0.1 (пакеты не уходят с машины), порт тот же."""
    lines = conf.split("\n")
    for i, ln in enumerate(lines):
        if ln.strip().lower() == "[peer]":
            lines.insert(i + 1, f"Endpoint = 127.0.0.1:{int(port)}")
            break
    return "\n".join(lines)


def _put(o: dict, k: str, v) -> None:
    """Вернуть поле: строка — как была; None — поля не было."""
    if v is None:
        o.pop(k, None)
    elif isinstance(v, str) and v:
        o[k] = v

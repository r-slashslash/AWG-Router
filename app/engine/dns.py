"""DNS на сервере (dnsproxy.py): куда идут запросы клиентов (выход клиента, выход правила по доменам),
запуск и присмотр."""
from __future__ import annotations

import errno
import ipaddress
import json
import os
import signal
import socket
import struct
import subprocess
import time

from .. import config, dnsaddr, domains, nftgen, protos, system
from ..i18n import Msg
from ..users import client_dns, dns_encrypt, dns_modes
from .common import APP_DIR, DNS_PORT, LOG_DIR, RUN_DIR, HelperRT, _sha, _trim_log, clock, log

DNSPROXY = os.path.join(APP_DIR, "dnsproxy.py")
DNS_CONF = os.path.join(RUN_DIR, "dns.json")
DNS_STATS = os.path.join(RUN_DIR, "dns-stats.json")
DNS_BEAT = os.path.join(RUN_DIR, "dns-beat")      # пульс dnsproxy.py: mtime обновляется раз в секунду
# вкладка «Сервер» открыта (dns_view с watch): файл трогается, и программа сама спрашивает общие серверы, до которых имена не
# дошли, — чтобы у каждого было время ответа (dnsproxy.Proxy.watch); закрыта — своих запросов нет
DNS_WATCH = os.path.join(RUN_DIR, "dns-watch")
DNS_NAMES = os.path.join(config.DATA_DIR, "dns-names.json")     # найденные адреса имён общих серверов (dns_servers)
DNS_LOG = "dnsproxy.log"
DNS_HANG = 15                   # с: пульса нет дольше — цикл событий стоит (как SNI_HANG у посредника; Ч1а.02)
# с: программа проработала дольше и упала — запустить сразу; упала раньше (тут же после запуска) — следующая попытка через
# DNS_PAUSE от запуска. До решений Ч пауза считалась всегда от запуска: первое падение в первую минуту после запуска панели,
# обновления или перезапуска сервера оставляло всех клиентов без имён до минуты
DNS_LIVED, DNS_PAUSE = 10, 60
DNS_OPEN_WAIT = 1.0             # с: только что запущенная программа открывает порт 53 (_dns_gate)
# «Сервер»: строка о именах без ответа (или дольше 2 с) за последние 10 минут (dnsproxy BAD_MINUTES) — когда их больше этой
# доли и не меньше числа: пара медленных сайтов у одного человека — не повод (Ч1а.09)
DNS_BAD_SHARE, DNS_BAD_MIN = 0.05, 20
# DNS на сервере — одна программа на клиентов всех протоколов (владелец 2026-12-10 12:29; этап 2.4, часть 2б — заменяет
# программу на протокол этапа 2.3): одни серверы DNS, «DNS на сервере» и шифрование (settings, как в 1.26.0), одна копия
# списков доменов. Режим контейнера — в маршрутизаторе на его адресе в связи, порт 53, отвечает подсетям всех входов; страж
# каждого входа ведёт порт 53 своих клиентов к ней. Режим хоста — слушает адреса всех включённых серверов (awg0, awgw0):
# выключатель одного протокола меняет только набор адресов (SIGHUP, dnsproxy.Proxy.sync_listeners) — без перезапуска и без
# сброса запросов клиентов другого. Свои у протокола в DNS — только адрес в его конфигах (dns_addr) и путь клиента (политика)
FIRST = "awg"
NAME = "dns"            # имя единственной программы в dns_procs (файлы — прежние: dns.json, dns-stats.json, dnsproxy.log)
# с: сервер DNS в конце очереди своего пути (вариант В, этап 2.3, часть 2д) — строка на «Сервере», только если он там уже
# столько: на «мигающем» пути (часть ответов теряется) сервер то уходит, то возвращается, и строка не должна пугать мигом
DNS_LAST_SHOW = 60.0


def pdns_on(st: dict) -> bool:
    """«DNS на сервере» включён — у всех протоколов сразу (один DNS, settings.panel_dns)."""
    return bool((st.get("settings") or {}).get("panel_dns"))


# адреса имён шифрованного своего DNS правил (dns.google): разбирает панель в своей сети, заново — раз в
# NAME_EVERY, не разобралось — через NAME_RETRY (прежний адрес остаётся)
NAME_EVERY, NAME_RETRY = 600.0, 60.0


class DnsMixin:
    """DNS на сервере: dnsproxy.py (часть Engine) — одна программа на все протоколы. dns_procs и dns_states — {имя: …} с
    одним именем (NAME); dns и dns_state — она сама (присвоение None убирает: так их ставят ошибка прохода, запуск движка и
    тесты)."""

    @property
    def dns_procs(self) -> dict:
        return self.__dict__.setdefault("_dns_procs", {})

    @property
    def dns_states(self) -> dict:
        return self.__dict__.setdefault("_dns_states", {})

    @property
    def dns(self):
        return self.dns_procs.get(NAME)

    @dns.setter
    def dns(self, v) -> None:
        self.__dict__["_dns_procs"] = {} if v is None else {NAME: v}

    @property
    def dns_state(self) -> dict | None:
        return self.dns_states.get(NAME)

    @dns_state.setter
    def dns_state(self, v) -> None:
        self.__dict__["_dns_states"] = {} if v is None else {NAME: v}

    def dns_plan(self, t: system.Target, st: dict | None = None) -> dict | None:
        """Программа DNS на сервере этого прохода: {"listen": [адреса], "nets": [подсети клиентов], "addrs": {протокол:
        адрес в его конфигах}} или None — негде или некому отвечать (st с выключенным «DNS на сервере» — тоже None; st None —
        где она была бы). Порт — 53 всегда.
        Режим контейнера — в маршрутизаторе, на его адресе в связи; подсети всех входов (client_groups: выключенного
        протокола среди них нет); адрес в конфигах протокола — адрес его сервера в VPN (10.8.1.0 или 10.8.1.1 у AmneziaWG,
        10.8.2.1 у WireGuard): страж входа ведёт порт 53 его клиентов к программе. Режим хоста — адреса всех включённых
        серверов (listen_addrs: с интерфейса или из конфига на диске, IP_FREEBIND), они же — адреса в конфигах. Демо и
        подделки тестов — первый адрес и подсети всех входов, как было."""
        if st is not None and not pdns_on(st):
            return None
        kind = getattr(t, "kind", None)
        if kind == "router":
            ra = (getattr(t, "link", None) or {}).get("router")
            nets = [(p, n) for p, how, n in system.client_groups(t) if how == "net"]
            if not ra or not nets:
                return None
            return {"listen": [ra], "nets": [n for _, n in nets],
                    "addrs": {p: a for p, _ in nets if (a := self._vpn_addr(t, p))}}
        las = self.listen_addrs(t)
        if not las:
            return None
        if kind != "host":
            _, listen, net = las[0]
            return {"listen": [listen], "nets": self.client_subnets(t, (listen, net)),
                    "addrs": {p: listen for p in protos.PROTOS}}
        # адреса в конфигах — только у протоколов с конфигами: вход SOCKS5 на хосте (часть 3в2) слушает адрес своего кабеля,
        # а конфигов у его пользователей нет (строка «DNS в конфигах» на «Сервере» его не называет)
        return {"listen": [a for _, a, _ in las], "nets": list(dict.fromkeys(n for _, _, n in las)),
                "addrs": {p: a for p, a, _ in las if p in protos.CONFIGS}}

    def _vpn_addr(self, t: system.Target, proto: str) -> str | None:
        """Адрес сервера протокола в VPN — из Address его конфига на диске (и у выключенного, и у остановленного). У входа
        SOCKS5 его нет: конфигов у пользователей прокси нет, имена программа входа спрашивает сама (этап 2.4, часть 3б)."""
        if proto == "socks":
            return None
        if proto == "wg":
            files = getattr(t, "wg_files", None)
            la = self._conf_addr(files) if files is not None else None
            if la is None:
                from .. import users, wginput
                try:
                    sc = wginput.read_conf()
                    return users.panel_dns_addr(sc) if sc else None
                except Exception:  # noqa: BLE001
                    return None
            return la[0]
        la = self._conf_addr(system.server_of(t))
        return la[0] if la else None

    def dns_selfs(self, t: system.Target, plan: dict) -> list[str]:
        """Адреса DNS на сервере, где программа сейчас не слушает, — и выключенных протоколов (из конфигов на диске): свой
        DNS правила или общий сервер с таким адресом программа не спрашивает (гоняла бы запрос сама себе), и выключатель
        одного протокола этот список не меняет (иначе — полное перечитывание настроек программы, а не только набора
        адресов). Адреса, на которых она слушает (plan["listen"]), программа добавляет к ним сама (dnsproxy.Proxy.load) —
        отсюда они не берутся: адрес кабеля входа SOCKS5 в режиме хоста есть только у включённого входа (адреса в конфиге
        у него нет), и выключатель SOCKS5 менял бы список (Н29, часть 6в2 этапа 2.4: соединения с серверами DNS открывались
        заново). Адреса AmneziaWG и WireGuard — из их конфигов, у включённого и у выключенного одинаково."""
        out = [a for a in plan["addrs"].values() if a]
        if getattr(t, "kind", None) in ("host", "router") and not config.DRY_RUN:
            # и адреса серверов в VPN (их пишут клиенты в конфигах; в маршрутизаторе по ним ничего не отвечает — спрашивать
            # нечего)
            for p in protos.CONFIGS:            # у входа SOCKS5 адреса сервера в VPN нет
                a = self._vpn_addr(t, p)
                out += [a] if a else []
        return sorted(set(out))

    # ------------------------------------------------------ DNS для клиентов
    def dns_routes(self, st: dict) -> tuple[dict | None, dict]:
        """Путь запросов DNS: основной выход политики клиента (с резервированием, как у его
        трафика); у «По умолчанию — Блокировать» — как правила вели бы трафик к серверам DNS (dns_path, #65) — к общим
        серверам DNS (settings.client_dns: один DNS на все протоколы, их и спрашивает программа).
        → (путь по умолчанию, {IP клиента: путь}) — только отличающиеся от общего; «@wg» среди ключей — общий путь протокола со
        своей общей политикой (этап 3.1, часть 2), тогда клиенты — все (dns_nets: иначе путь клиента WireGuard «как у AmneziaWG»
        стал бы путём его протокола).
        Путь — {"mark", "tcp"} (метка выхода; через SOCKS5 — по TCP) или None — блок. Выход,
        которого сейчас нет среди запущенных, — тоже блок: метка без правила ip rule ушла бы
        напрямую. У «Блокировать» с серверами на разных путях — ещё "each": свой путь у каждого сервера (dns_block_path,
        этап 2.3, часть 2в)."""
        gp, cps = self._policies(st)
        split = {k for k in cps if k.startswith("@")}
        own = set(split)
        if split:
            _, client_map = nftgen.layout(gp, cps, {u["num"] for u in self._up_list(st)}, self.sticky_nums())
            split = {k for k in split if client_map.get(k, "p_global") != "p_global"}
        route = self._dns_route_fn(st)
        servers = self.dns_servers(st)
        default = self.dns_path(st, None, gp["default"], route, servers)[0]
        # правила ядра одинаковы, а путь имён — нет: у AmneziaWG «Блокировать» по настройке (имена — к серверам DNS, как ведут его
        # правила), у этого протокола — пока лежит его выход (отказ). С общим путём имена его клиентов шли прямо с сервера (Ю2.01)
        split |= {k for k in own if self.dns_path(st, k, cps[k]["default"], route, servers)[0] != default}
        pk_of = {c["ip"]: c["public_key"] for c in getattr(self, "led", None) or () if c.get("ip")}
        routes = {}
        for ip, pol in cps.items():
            if ip.startswith("@") and ip not in split:
                continue
            r = self.dns_path(st, ip if ip in split else pk_of.get(ip), pol["default"], route, servers)[0]
            if r != default or split:
                routes[ip] = r
        return default, routes

    def dns_servers(self, st: dict) -> list[str]:
        """Общие «Серверы DNS» — как их спрашивает программа: запись с именем — всегда с адресом («#IPv4», dnsaddr.for_proxy), на
        любом пути (#96). Спросить адрес самой программе не у кого: общие серверы — они же и есть. Адрес, вписанный руками, —
        главный; остальные ищет панель резолвером сервера (dns_lookup), и найденное лежит на диске: после перезагрузки
        резолвер самого сервера может ещё не отвечать. Не нашёлся — запись без адреса: программа её не спрашивает."""
        entries = client_dns(st.get("settings") or {})
        names = dnsaddr.names(entries)
        if not names and not os.path.exists(DNS_NAMES):
            return entries
        out = self._addressed(entries)
        if not config.DRY_RUN:
            self._names_keep({n: hit[0] for n in names if (hit := self._dns_names.get(n)) and hit[0]})
        return out

    def _addressed(self, entries: list[str]) -> list[str]:
        """Записи для программы DNS — с адресами имён (for_proxy): сначала каждый сервер, как вписан, потом запасные адреса имён
        (Ю2.02). Молчит первый адрес сервиса — отвечает следующий сервер из списка, а нет его — второй адрес."""
        names = dnsaddr.names(entries)
        ips = self.dns_lookup(names) if names else {}
        out = [dnsaddr.for_proxy(e, ips) for e in entries]
        cache = self.__dict__.get("_dns_names") or {}
        spare = {n: cache[n][0][1] for n in names if n in cache and cache[n][0] and len(cache[n][0]) > 1}
        for e in entries:
            if dnsaddr.names([e]) and dnsaddr.host(e) in spare and (x := dnsaddr.for_proxy(e, spare)) not in out:
                out.append(x)
        return out

    @staticmethod
    def dns_shown(st: dict, used) -> dict:
        """Записи программы DNS, адрес которым нашла панель, → как их вписал человек: {запись с адресом: запись}. Вписанный руками
        адрес («#IPv4») — часть записи: два таких — два сервера, и на «Сервере» их видно порознь (Ю2.05)."""
        rules = [*((st.get("routing") or {}).get("rules") or ()), *(r for c in (st.get("clients") or {}).values() for r in c.get("rules") or ())]
        mine = {*client_dns(st.get("settings") or {}), *(e for r in rules for e in r.get("dns") or () if isinstance(e, str))}
        return {e: dnsaddr.bare(e) for e in used if "#" in e and e not in mine}

    def _names_saved(self) -> dict:
        """Адреса имён общих серверов с диска: {имя: [IPv4, запасной]}; файла нет или он испорчен — {}."""
        try:
            with open(DNS_NAMES) as f:
                d = json.load(f)
            return {str(n): [str(ipaddress.IPv4Address(ip)) for ip in ips] for n, ips in d.items() if isinstance(ips, list) and ips}
        except (OSError, ValueError, AttributeError):
            return {}

    def _names_keep(self, ips: dict) -> None:
        """Адреса имён общих серверов — на диск, когда они другие; имён нет — файла нет."""
        if getattr(self, "_names_disk", None) is None:
            self._names_disk = self._names_saved()
        if ips == self._names_disk and (ips or not os.path.exists(DNS_NAMES)):
            return
        try:
            if ips:
                os.makedirs(config.DATA_DIR, exist_ok=True)
                with open(DNS_NAMES + ".tmp", "w") as f:
                    json.dump(ips, f)
                os.replace(DNS_NAMES + ".tmp", DNS_NAMES)
            else:
                os.unlink(DNS_NAMES)
            self._names_disk = dict(ips)
        except OSError as e:
            log.info("dns names: %s", e)

    def dns_nets(self, t: system.Target, routes: dict, dom: dict) -> dict:
        """Общие пути и политики протоколов, которые не как у AmneziaWG, — по подсети: {подсеть: {"route", "policy"}} (dnsproxy
        видит только адрес клиента). Из routes и dom["clients"] ключи протоколов уходят сюда. {} — у всех одно: настройки
        программы — какими были до этапа 3.1."""
        ps = {k: v for k, v in dom["clients"].items() if k.startswith("@")}
        for k in ps:
            dom["clients"].pop(k)
        ways = {k: routes.pop(k) for k in [k for k in routes if k.startswith("@")]}
        return {net: {"route": ways["@" + p], "policy": ps.get("@" + p, "p_global")} for p, net in sorted(self.proto_nets(t).items())
                if "@" + p in ways}

    def dns_path(self, st: dict, pk: str | None, eff, route, servers) -> tuple[dict | None, object]:
        """Путь запросов DNS клиента pk (None — общая политика), у которого выход по умолчанию после resolve — eff.
        → (путь {"mark", "tcp"} | None — отказ, выход пути после resolve).
        Выход есть — его путь. Блок по настройкам («По умолчанию» — «Блокировать», не балансировка) — путь, которым
        правила клиента вели бы трафик к самим серверам DNS (dns_block_path; решение владельца 2026-12-04, #65: иначе
        DNS на сервере отказывал во всех именах, и сайты правил «Напрямую» по адресам не открывались по имени); клиенту, которому
        не разрешено ничего, — отказ (владелец 2026-12-24). Временный
        блок (выход подключается или лежит, его резерв «Блокировать»; у балансировки — «Если все выходы недоступны») —
        отказ, как раньше: иначе имена уходили бы мимо выхода. Политика — policy_for: «По умолчанию» и правила берутся
        из неё, а не из общих настроек (у протоколов 1.27.0 они будут свои)."""
        r = route(eff)
        if r is not None:
            return r, eff
        pol = self.policy_for(st, pk)
        if pol["default"] != "block" or pol.get("balanced"):
            return None, "block"
        return self.dns_block_path(st, pol, pk, route, servers)

    def dns_block_path(self, st: dict, pol: dict, pk: str | None, route, servers) -> tuple[dict | None, object]:
        """Клиент с «По умолчанию — Блокировать» (#65): путь, которым его правила по адресам вели бы трафик к серверам
        DNS (servers — по порядку, как их спрашивает dnsproxy.py: следующий — только если не ответил предыдущий). У
        каждого сервера — свой путь (дорогой вариант #65, этап 2.3, часть 2в; dns_block_legs): путь — {"mark", "tcp"}
        первого сервера и "each": [[сервер, метка, tcp], …] — серверы, которые спрашивать, каждый своим путём. Все
        спрашиваемые серверы одним путём (все через одно правило, все «Напрямую», когда все в блоке) — просто этот путь,
        как у всех клиентов. Первый же сервер с временным блоком — отказ (None), как раньше.
        → (путь | None, выход первого сервера после resolve)."""
        legs = self.dns_block_legs(st, pol, pk, route, servers)
        s0, p0, e0 = legs[0]
        if s0 is None or p0 is None:
            return p0, e0               # все в блоке — «Напрямую» у всех; временный блок у первого или не разрешено ничего — отказ
        if [s for s, _, _ in legs] == list(servers) and all(p == p0 for _, p, _ in legs):
            return p0, e0               # все серверы — одним путём: как у остальных клиентов (тот же ключ кэша)
        return {**p0, "each": [[s, int(p["mark"]), bool(p["tcp"])] for s, p, _ in legs]}, e0

    def dns_block_legs(self, st: dict, pol: dict, pk: str | None, route, servers) -> list[tuple]:
        """Пути к серверам DNS клиента с «По умолчанию — Блокировать» (#65): [(сервер, путь, выход после resolve)] по
        порядку servers — только тех, к которым правила по адресам ведут не в блок; у каждого — путь его правила (как у
        трафика: выход, балансировка, лимит, «Напрямую», «Напрямую — адрес»). Правило «Блокировать» или ни одного правила
        («По умолчанию» — блок) — сервер не спрашивается: трафик к нему правила не пускают. Частные сети
        (nftgen.LOCAL_NETS) — напрямую с сервера, как трафик клиента туда; служебные адреса облака клиентам закрыты — как
        блок. Правила по доменам не смотрятся: сервер DNS спрашивается по адресу, имени нет. Запись с именем (#96) — по адресу,
        который ей нашла панель или вписал владелец (dns_servers); в пути — вся запись: по ней программа знает имя и путь.
        **Временный блок** у сервера (выход правила подключается, лежит с резервом «Блокировать», лимит с «Блокировать») —
        список кончается перед ним: дальше серверы не спрашиваются (отказ, а не следующий сервер — тот увёл бы имена мимо
        выхода, решение владельца 2026-12-04 08:41, «в силе у каждого пути»); у первого же сервера — [(сервер, None,
        выход)]: отказ во всём. Все серверы в блоке — [(None, путь «Напрямую», выход)]: все серверы с самого сервера
        (основной исходящий адрес; не работает — путь None, отказ). Клиенту, которому правила не разрешают ничего
        (_allows_nothing), имена незачем — [(None, None, "block")]: отказ, наружу не уходит ничего (владелец 2026-12-24 08:14;
        сервер DNS в частной сети спрашивается и тогда — туда клиенту можно)."""
        dl = self.domain_lists(st)
        own = pol.get("own", False)
        link = ipaddress.IPv4Network(nftgen.LINK_LOCAL)
        local = [ipaddress.IPv4Network(n) for n in nftgen.LOCAL_NETS]
        legs = []
        for entry in servers:
            ip = dnsaddr.address(entry)
            if not ip:
                continue                # имя без адреса: программа такой сервер не спрашивает
            a = ipaddress.IPv4Address(ip)
            if a in link or ip in nftgen.CLOUD_ADDRS:
                continue                # клиентам закрыты всегда (c_forward)
            if any(a in n for n in local):
                legs.append((entry, {"mark": 0, "tcp": False}, "direct"))      # частная сеть: с сервера при любых правилах
                continue
            hit = None
            for r in pol["rules"]:
                if not any(lid in dl for lid in r["lists"]) and any(self.matcher.contains(lid, ip) for lid in r["lists"]):
                    hit = r
                    break
            if hit is None or (hit.get("outbound") == "block" and not hit.get("balance")):
                continue                # ни одно правило («По умолчанию» — блок) или правило «Блокировать»
            out, _ = self.rule_out(st, hit, pk, own)
            eff = self.resolve(out, st, proto=pol.get("proto"))
            path = route(eff)
            if path is None:            # выход правила подключается, лежит, лимит — временный блок
                return legs or [(entry, None, eff)]
            legs.append((entry, path, eff))
        if legs:
            return legs
        if _allows_nothing(pol):
            return [(None, None, "block")]
        eff = self.resolve("direct", st, proto=pol.get("proto"))    # с основного адреса его протокола (Ч2б.03)
        return [(None, route(eff), eff)]

    def dns_paths(self, st: dict, pk: str | None, eff, route, servers) -> list[tuple]:
        """Пути запросов DNS клиента по порядку серверов — для «Проверки маршрута» (resolve_name): [(путь, выход после
        resolve)] без повторов; [] — отказ. У клиента с выходом — один путь (dns_path); у «По умолчанию — Блокировать» —
        пути его серверов (dns_block_legs), как их спрашивает dnsproxy.py: следующий — если не ответил предыдущий."""
        r = route(eff)
        if r is not None:
            return [(r, eff)]
        pol = self.policy_for(st, pk)
        if pol["default"] != "block" or pol.get("balanced"):
            return []
        out = []
        for _, path, e in self.dns_block_legs(st, pol, pk, route, servers):
            if path is None:
                break
            if all(path != p for p, _ in out):
                out.append((path, e))
        return out

    def _dns_route_fn(self, st: dict):
        """Выход после resolve → путь запроса DNS: {"mark", "tcp"} или None (блок; выход не запущен —
        тоже: метка без правила ip rule ушла бы напрямую)."""
        running = {r.num for r in self.rt.values()}
        kinds = {}
        for u in st["upstreams"]:
            try:
                kinds[u["num"]] = self.parsed(u).kind
            except Exception:  # noqa: BLE001
                pass

        def route(eff):
            if isinstance(eff, nftgen.Addr):        # «Напрямую — адрес»: DNS тем же путём, что и трафик клиента
                return {"mark": nftgen.addr_mark(eff.k), "tcp": False}
            if eff == "direct":
                return {"mark": 0, "tcp": False}
            if isinstance(eff, int) and (eff in running or config.DRY_RUN):
                return {"mark": nftgen.mark_for(eff), "tcp": kinds.get(eff) == "socks5"}
            return None
        return route

    def dns_domains(self, st: dict) -> dict:
        """Правила по доменам для dnsproxy.py: имя из правила разбирается через выход правила.
        → {"lists": {id: файл}, "policies": {имя: [[списки, путь|None|False]]}, "clients": {IP: имя}}. Путь None — обычным
        путём клиента (правило «Блокировать»: сайт закрыт навсегда, своего DNS правила такое имя не спрашивает). False —
        отказ: выход правила сейчас в блоке (подключается, лежит с резервом «Блокировать», лимит, балансировка без рабочих
        выходов) — сайты закрыты, и их имена мимо выхода тоже не идут (владелец 2026-12-16, ответ Д; Ч6.23 — раньше путём
        клиента, часто прямо с сервера; как у выхода самого клиента, dns_path). Резерв «Напрямую» — его путь. Имена политик —
        из nftgen.layout, как у nftables и sniproxy.py."""
        gp, cps = self._policies(st)
        up_nums = {u["num"] for u in self._up_list(st)}
        policies, client_map = nftgen.layout(gp, cps, up_nums, self.sticky_nums())
        route = self._dns_route_fn(st)

        def way(o):
            if o == "block":
                return None                     # правило «Блокировать» (временный блок — common.HELD и выходы, _policies)
            eff = self.resolve(o, st)
            return (route(eff) if eff != "block" else None) or False
        pols = {}
        for n, p in policies.items():
            rules = []
            if p.get("dns"):
                # со своим DNS — все правила по сайтам по порядку: [списки, путь|None|False, серверы]
                for lids, o, servers in p["dns"]:
                    r = way(o)
                    rules.append([list(lids), r, self.dns_entries(servers, _system(r))])
            else:
                for lids, o in p.get("domain") or ():
                    # и без пути («Блокировать»): dnsproxy.py должен знать, что имя — из правила (записи HTTPS и SVCB
                    # ему — «нет»: с ключами ECH правило не узнало бы сайт по имени)
                    rules.append([list(lids), way(o)])
            if rules:
                pols[n] = rules
        lids = sorted({lid for rules in pols.values() for rule in rules for lid in rule[0]})
        # все клиенты со своей политикой, а не только с правилами по доменам: клиента, которого здесь
        # нет, dnsproxy.py считает клиентом общей политики и разбирал бы имена через её выходы
        return {"lists": {lid: domains.path_for(lid) for lid in lids}, "policies": pols,
                "clients": dict(client_map)}

    def dns_entries(self, entries, direct: bool = True) -> list[str]:
        """Записи своего DNS правила для dnsproxy.py. На пути «напрямую» с адреса системы у имени шифрованного
        сервиса — его адрес (dnsaddr.for_proxy; из кэша, устаревшие и новые разбираются здесь, не дольше
        dnsaddr.LOOKUP_TIMEOUT): панель в сети хоста выходит с того же адреса. На пути через выход и «Напрямую — адрес»
        (direct=False) панель имя не разбирает: её запрос ушёл бы с сервера мимо выхода (владелец 2026-11-26) или с адреса
        системы, а не с выбранного (проверка 1.25.0, А11) — адрес найдёт dnsproxy.py тем же путём (_name_addr)."""
        entries = [e for e in entries or () if isinstance(e, str)]
        return self._addressed(entries) if direct else [dnsaddr.for_proxy(e, {}) for e in entries]

    def dns_names_check(self, names, out: str) -> dict[str, str]:
        """Сохранение правила из панели: находятся ли имена шифрованного своего DNS — тем путём, которым пойдёт правило
        (out — его выход): через выход и «Напрямую — адрес» — запросом из сети сервера AWG с меткой пути (tgreq.py, как
        «Проверка маршрута»), «напрямую» с адреса системы — в сети панели (dns_lookup). Проверить нечем (выход не
        работает, блок, демо) — все имена «есть»."""
        names = list(names)
        if not names:
            return {}
        st = self.store.snapshot()
        try:
            eff = self.resolve(out, st)
        except Exception:  # noqa: BLE001  — неизвестный выход и т. п.: проверить нечем
            eff = "block"
        if config.DRY_RUN or eff == "block":
            return {n: "?" for n in names}
        if eff == "direct":
            return self.dns_lookup(names)
        t = getattr(self, "target", None)
        addr = isinstance(eff, nftgen.Addr)
        if not t or not addr and eff not in {r.num for r in self.rt.values()}:
            return {n: "?" for n in names}
        # через выход — с его меткой; «Напрямую — адрес» — с меткой адреса (с него, а не с адреса системы, А11)
        mark = nftgen.addr_mark(eff.k) if addr else nftgen.mark_for(eff)
        cache = self.__dict__.setdefault("_dns_via", {})      # (метка пути, имя) → (адрес | None, когда)
        now, got = time.monotonic(), {}
        for n in names:
            hit = cache.get((mark, n))
            if not hit or now - hit[1] > (NAME_EVERY if hit[0] else NAME_RETRY):
                ips = self.dns_via_mark(t, mark, n)
                hit = cache[(mark, n)] = (ips[0] if ips else None, now)
            if hit[0]:
                got[n] = hit[0]
        return got

    # адреса, которые в демо «умеют» DoH и DoT (остальные — как DNS провайдера: только без шифрования)
    DEMO_ENC = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "77.88.8.8", "77.88.8.1",
                "94.140.14.14", "94.140.15.15", "223.5.5.5", "223.6.6.6", "208.67.222.222", "208.67.220.220"}

    def dns_probe(self, servers, mode: str) -> dict[str, dict]:
        """Сохранение «Сервера» (Л2.05): отвечают ли серверы DNS — каждый своим способом (цифры — mode, запись с именем — как
        вписана; #96) и без шифрования — из сети сервера AWG («напрямую», как их спрашивает DNS на сервере).
        {запись: {"mode", "enc": ответил, "plain": ответил без шифрования, "cert": сертификат не подошёл}}; проверить нечем — {}."""
        servers = list(servers)
        if config.DRY_RUN:
            return {s: {"mode": dnsaddr.mode(s) or mode, "enc": not dnsaddr.is_plain(s) or s in self.DEMO_ENC, "plain": True,
                        "cert": False} for s in servers}
        t = getattr(self, "target", None)
        if not t or not servers:
            return {}
        full = self._addressed(servers)
        ask = {**dict(zip(full, servers)), **{x: dnsaddr.bare(x) for x in full[len(servers):]}}     # и запасные адреса имён
        try:
            p = t.ns(["python3", DNSPROXY, "--probe"], input=json.dumps({"servers": list(ask), "mode": mode}),
                     check=False, timeout=20)
            got = json.loads(p.stdout or "{}")
        except Exception as e:  # noqa: BLE001  — не проверилось: сохранять, как раньше
            log.info("dns probe: %s", e)
            return {}
        out: dict[str, dict] = {}
        for s, v in got.items():
            if s in ask and isinstance(v, dict) and not (out.get(ask[s]) or {}).get("enc"):     # ответил один из адресов — отвечает сервер
                out[ask[s]] = {"mode": str(v.get("mode")), **{k: bool(v.get(k)) for k in ("enc", "plain", "cert")}}
        return out

    def dns_lookup(self, names, fresh: bool = False) -> dict[str, str]:
        """Адреса имён шифрованных серверов DNS — своего DNS правил и общих (#96): {имя: IPv4}, не разобранных нет. Из кэша;
        устаревшие (и все — с fresh) разбираются заново, прежний адрес (после запуска панели — с диска, _names_saved) остаётся,
        если не разобралось. Демо — любое имя (DEVELOPMENT.md)."""
        if config.DRY_RUN:
            return {n: "192.0.2.53" for n in names}
        cache = self.__dict__.get("_dns_names")      # имя → (адрес | None, когда разбирали); тесты — __new__
        if cache is None:
            cache = self._dns_names = {n: (ip, -1e9) for n, ip in self._names_saved().items()}
        now = time.monotonic()
        stale = [n for n in names if fresh or n not in cache
                 or now - cache[n][1] > (NAME_EVERY if cache[n][0] else NAME_RETRY)]
        if stale:
            def late(n, ips):
                cache[n] = (ips, time.monotonic())
                self.trigger()
            # резолвер сервера молчит (сразу после перезагрузки): проход ждёт его LOOKUP_TIMEOUT на всех, а не на каждое правило со своим
            # DNS по очереди (Ю2.04); кто ответил позже — найдётся следующим проходом. Сохранение в панели (fresh) ждёт само по себе
            spent = self.__dict__.setdefault("_names_spent", [now, 0.0])
            if now - spent[0] > NAME_RETRY / 2:
                spent[:] = [now, 0.0]
            got = dnsaddr.lookup(stale, dnsaddr.LOOKUP_TIMEOUT if fresh else max(0.05, dnsaddr.LOOKUP_TIMEOUT - spent[1]),
                                 keep={n: cache[n][0] for n in stale if n in cache}, late=late)
            if not fresh:
                spent[1] += time.monotonic() - now
            for n in stale:
                if n not in cache or cache[n][1] <= now:        # late мог уже успеть
                    cache[n] = (got.get(n) or (cache.get(n) or (None,))[0], now)
        return {n: cache[n][0][0] for n in names if n in cache and cache[n][0]}

    def _stop_dns(self) -> None:
        """Остановить программу DNS на сервере."""
        procs = self.dns_procs
        for name in list(procs):
            d = procs.pop(name)
            self.dns_states.pop(name, None)
            if d and d.proc.poll() is None:
                d.proc.terminate()
                try:
                    d.proc.wait(5)
                except subprocess.TimeoutExpired:
                    d.proc.kill()

    _dns_on: tuple = ()                 # адреса, где на порту 53 слушает программа DNS панели (режим хоста)
    _dns_put: tuple | None = None       # и какие из них открыты в правилах; None — не известно

    def dns_open_text(self, text: str) -> str:
        """К новому набору правил — порт 53, открытый там, где его сейчас держит программа панели: без паузы (_dns_gate)."""
        return nftgen.dns_open(self._dns_on) if f"chain {nftgen.DNS_ON} " in text else ""

    def dns_open_done(self) -> None:
        self._dns_put = self._dns_on

    def _dns_holds(self) -> tuple:
        """Адреса сервера, на которых порт 53 — и UDP, и TCP — держит сама программа DNS панели: по её сокетам, а не по её словам.
        Своя программа DNS владельца (AdGuard Home на всех адресах) могла запуститься раньше (Ю2.10)."""
        d = self.dns
        if not d or d.proc.poll() is not None:
            return ()
        root, got = f"/proc/{d.proc.pid}", []
        try:
            mine = set()
            with os.scandir(root + "/fd") as it:
                for x in it:
                    try:
                        mine.add(os.readlink(x.path))
                    except OSError:
                        pass
            for name, state in (("udp", "07"), ("tcp", "0A")):
                here = set()
                with open(f"{root}/net/{name}") as f:
                    next(f, None)
                    for ln in f:
                        x = ln.split()
                        if x[3] != state:
                            if name == "tcp":
                                break           # слушающие — первыми, дальше соединения
                            continue
                        addr, port = x[1].split(":")
                        if int(port, 16) == DNS_PORT and f"socket:[{x[9]}]" in mine:
                            here.add(socket.inet_ntoa(struct.pack("=I", int(addr, 16))))
                got.append(here)
        except (OSError, ValueError, IndexError):
            return ()
        return tuple(sorted(got[0] & got[1]))

    def _dns_gate(self, t: system.Target, st: dict, shut: bool = False) -> None:
        """Режим хоста: порт 53 открыт клиентам только там, где на нём слушает программа панели; занял его кто-то другой — закрыт, имена
        мимо «Блокировать» и своего выхода не уходят (Ю2.10; владелец 2026-12-25: «кто запустился, того и тапки», но «мимо ничего не
        идёт»). Только что запущенная или узнавшая новый адрес открывает его через миг — его и ждём, но недолго: со следующего прохода —
        тоже. shut — панель останавливают: порт сейчас освободится."""
        if getattr(t, "kind", None) != "host" or config.DRY_RUN or not pdns_on(st):
            self._dns_on, self._dns_put = (), None
            return
        want = set() if shut else set((self.dns_state or {}).get("listens") or ())
        new, self._dns_new = getattr(self, "_dns_new", False), False
        end = time.monotonic() + (DNS_OPEN_WAIT if new else 0)
        on = () if shut else self._dns_holds()
        while want - set(on) and time.monotonic() < end and self.dns and self.dns.proc.poll() is None:
            time.sleep(0.05)
            on = self._dns_holds()
        self._dns_on = on
        if on == self._dns_put:
            return
        path = os.path.join(RUN_DIR, "dns-open.nft")
        with open(path, "w") as f:
            f.write(nftgen.dns_open(on))
        # таблицы ещё нет, или она прежнего выпуска — не ошибка: в новом наборе они уже будут (_put_rules)
        done = t.ns(["nft", "-f", path], check=False, timeout=30)
        self._dns_put = on if getattr(done, "returncode", 1) == 0 else None

    def _dns_hung(self) -> bool:
        """Программа DNS жива, но её цикл событий стоит (HelperRT.hung)."""
        d = self.dns
        return bool(d) and d.hung(DNS_BEAT, DNS_HANG)

    def _sync_dns(self, t: system.Target, st: dict) -> None:
        """Держит dnsproxy.py запущенным, пока включён «DNS на сервере»: одна программа на клиентов всех протоколов (один
        DNS — владелец 2026-12-10 12:29). Выключили сервер одного протокола — у программы меняется только набор адресов и
        подсетей (SIGHUP: dnsproxy перечитывает их без сброса остального, Proxy.load), её ключ — цель, а не адреса:
        перезапуска нет."""
        if not pdns_on(st):
            if self.dns_procs:
                self._stop_dns()
                self._input_rule(t, "del", [("udp", DNS_PORT), ("tcp", DNS_PORT)])
            self.dns_state = None
            # остановили сами, не падение: включат снова — запустить сразу (пауза 60 с — только после падения; иначе
            # «выключили и включили» в ту же минуту оставляло перехват без программы — имена не разбирались до минуты)
            self._dns_retry = 0.0
            return
        if not isinstance(getattr(self, "_dns_retry", None), (int, float)):
            self._dns_retry = 0.0
        plan = self.dns_plan(t, st)
        if not plan:
            self._stop_dns()
            self._dns_retry = 0.0           # остановили сами (адреса ещё нет): когда появится — запустить сразу
            if any(self._proto_up(t, st, p) for p in protos.PROTOS):
                self.dns_state = {"state": "error", "error": Msg("dns.no_addr", iface=t.iface)}
            else:
                self.dns_state = None       # все серверы выключены: отвечать некому
            return
        sec = st["settings"]
        state = {"state": "on", "listen": plan["listen"][0], "listens": plan["listen"], "port": DNS_PORT,
                 "addrs": plan["addrs"], "encrypt": dns_encrypt(sec), "modes": dns_modes(sec)}
        if config.DRY_RUN:
            self.dns_state = state
            return
        dom = self.dns_domains(st)
        default, routes = self.dns_routes(st)
        nets = self.dns_nets(t, routes, dom)
        mt = {f: os.path.getmtime(f) if os.path.exists(f) else 0 for f in dom["lists"].values()}
        cfg = {"listen": plan["listen"], "port": DNS_PORT, "clients": plan["nets"][0], "client_nets": plan["nets"], **self.behind_job(),
               "stats": DNS_STATS, "beat": DNS_BEAT, "watch": DNS_WATCH, "upstreams": self.dns_servers(st),
               "encrypt": dns_encrypt(sec),
               "default": default, "routes": routes, "dom": dom, **({"nets": nets} if nets else {}),
               # пути «Напрямую — адрес» (их метки): у каждого пути «напрямую» своя проверка «серверы DNS не отвечают»
               "addr_marks": [nftgen.ADDR_LO, nftgen.ADDR_HI],
               # метка выхода → отпечаток его конфига: выход сменил страну или новый занял номер удалённого — ответы, полученные
               # через прежний, программа забывает (Ч1а.08)
               "exits": {str(nftgen.mark_for(u["num"])): _sha(str(u.get("config") or "")) for u in st["upstreams"]},
               # адреса DNS на сервере (и выключенных протоколов, и серверов в VPN): общий сервер или свой DNS правила с
               # таким адресом программа не спрашивает — он спрашивал бы сам себя
               "self": self.dns_selfs(t, plan)}
        own = [e for rules in dom["policies"].values() for r in rules if len(r) >= 3 for e in r[2] or ()]
        cfg["shown"] = self.dns_shown(st, [*cfg["upstreams"], *own])
        self._run_dns(t, cfg, mt, state)

    def _proto_up(self, t: system.Target, st: dict, proto: str) -> bool:
        """Сервер протокола включён (его клиентам есть кому отвечать): у AmneziaWG — не выключен, у остальных — выключатель."""
        if proto == FIRST:
            return not system.awg_is_off(t)
        return protos.is_on(st, proto)

    def _run_dns(self, t: system.Target, cfg: dict, mt: dict, state: dict) -> None:
        """Программа DNS на сервере: запустить, перечитать настройки (SIGHUP) или оставить как есть. Ключ — цель (новая
        цель — новая программа), не адреса: смена набора адресов (выключатель протокола) — SIGHUP."""
        h = _sha(json.dumps([cfg, mt], sort_keys=True))
        key = t.key
        d = self.dns
        if d and (d.key != key or d.proc.poll() is not None or self._dns_hung()):
            if d.key == key:
                self._dns_died(d)
            self._stop_dns()
            d = None
        if d is None or d.cfg_hash != h:
            with open(DNS_CONF + ".tmp", "w") as f:
                json.dump(cfg, f)
            os.replace(DNS_CONF + ".tmp", DNS_CONF)
        if d is None:
            wait = DNS_PAUSE - (clock() - self._dns_retry) if self._dns_retry else 0     # 0.0 — запустить сразу
            if wait > 0:
                # упала сразу после запуска: следующая попытка позже. Сказать, а не промолчать: без состояния вкладка «Сервер»
                # не писала о DNS ничего, хотя имён не было ни у кого (Ч1а.02); ошибку запуска с подробностями не затирать
                cur = self.dns_state or {}
                if getattr(cur.get("error"), "key", "") != "dns.start_failed":
                    self.dns_state = {"state": "error", "listen": state["listen"], "port": DNS_PORT,
                                      "error": Msg("dns.restart_wait", s=max(1, round(wait)))}
                return
            self._dns_retry = clock()
            try:
                os.unlink(DNS_BEAT)         # пульс прошлого процесса: с ним присмотр убил бы новый, пока тот разбирает списки
            except OSError:
                pass
            logp = os.path.join(LOG_DIR, DNS_LOG)
            _trim_log(logp)
            with open(logp, "a") as logf:
                proc = subprocess.Popen(["nsenter", "-t", str(t.pid), "-n", "--", "python3", DNSPROXY, DNS_CONF],
                                        stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
            time.sleep(0.5)
            if proc.poll() is not None:
                try:
                    with open(logp) as f:
                        tail = f.read()[-300:].strip()
                except OSError:
                    tail = ""
                if os.strerror(errno.EADDRINUSE) in tail or f"[Errno {errno.EADDRINUSE}]" in tail:
                    tail = Msg("srv.port_busy", port=DNS_PORT)      # своя программа DNS на сервере: словами, а не хвостом журнала
                self.dns_state = {"state": "error", "listen": state["listen"], "port": DNS_PORT,
                                  "error": Msg("dns.start_failed", detail=tail)}
                if not getattr(self, "_dns_said", False):       # попытка — раз в минуту, а сказать — один раз (Ч6.20)
                    self._dns_said = True
                    self.event("error", Msg("ev.dns_failed", detail=tail))
                return
            self._dns_said = False
            self.dns, self._dns_new = HelperRT(proc, key, h), True
            self._input_rule(t, "add", [("udp", DNS_PORT), ("tcp", DNS_PORT)])
        elif d.cfg_hash != h:
            d.proc.send_signal(signal.SIGHUP)       # перечитать пути, серверы и адреса
            d.cfg_hash, self._dns_new = h, True
        self.dns_states[NAME] = state

    def _dns_died(self, d: HelperRT) -> None:
        """Программа DNS упала или зависла. Проработала DNS_LIVED — запустить сразу, в этом же проходе; пауза (DNS_PAUSE) — только
        упавшей тут же. Событие — не чаще раза в минуту: падает раз за разом — не поток строк."""
        now = clock()
        if now - d.started >= DNS_LIVED:
            self._dns_retry = 0.0
        if now - getattr(self, "_dns_died_at", -60.0) >= 60:
            self._dns_died_at = now
            self.event("warn", Msg("ev.dns_died"))

    def dns_own_addrs(self) -> list[str]:
        """Адреса самого DNS на сервере, и когда он ещё выключен: общий сервер с таким адресом (цифрами или именем, которое на него
        указывает) спрашивал бы сам себя — отказ при сохранении (users._dns_names)."""
        t = getattr(self, "target", None)
        plan = self.dns_plan(t) if t else None
        return sorted({*plan["listen"], *self.dns_selfs(t, plan)}) if plan else self.dns_listen()

    def dns_listen(self) -> list[str]:
        """Адреса DNS на сервере сейчас (пусто — выключен или не запустился): где слушает программа и адреса серверов в
        VPN, которые клиенты пишут в конфигах (режим контейнера). Свой DNS правила с таким адресом — отказ при сохранении
        (checks.rules): он спрашивал бы сам себя."""
        d = self.dns_state or {}
        if d.get("state") != "on":
            return []
        out = []
        for a in [*(d.get("listens") or [d.get("listen")]), *(d.get("addrs") or {}).values()]:
            if a and a not in out:
                out.append(a)
        return out

    def dns_addr(self, proto: str = "awg") -> str | None:
        """Адрес DNS на сервере для конфигов клиентов протокола (None — программа не работает или его сервера в ней нет):
        в режиме хоста — его адрес, на котором слушает программа, в режиме контейнера — адрес его сервера в VPN (его порт
        53 страж входа ведёт к программе в маршрутизаторе)."""
        d = self.dns_state or {}
        if d.get("state") != "on":
            return None
        return (d.get("addrs") or {}).get(proto)

    def dns_view(self, watch: bool = False) -> dict | None:
        """Для интерфейса и бота: состояние и счётчики DNS на сервере (одна программа на все протоколы). watch — смотрят на
        время ответа серверов (открыта вкладка «Сервер»): программа спросит тех, кого имена не спрашивали (DNS_WATCH)."""
        d = self.dns_state
        if watch and d and self.dns and not config.DRY_RUN:
            try:
                with open(DNS_WATCH, "a"):
                    os.utime(DNS_WATCH)
            except OSError:
                pass
        return self._dns_view_of(d) if d else None

    def _dns_view_of(self, state: dict) -> dict:
        """Состояние и счётчики программы DNS на сервере."""
        v = dict(state)
        d = self.dns
        if config.DRY_RUN and v.get("state") == "on":
            v["servers"] = [{"server": dnsaddr.bare(e), "ms": 24 + 13 * i}
                            for i, e in enumerate(client_dns(self.store.snapshot().get("settings") or {}))]
        if d and not config.DRY_RUN:
            try:
                with open(DNS_STATS) as f:
                    s = json.load(f)
                if s.get("pid") == d.proc.pid:
                    v.update({k: s.get(k) for k in ("queries", "cached", "errors", "refused", "cache")})
                    # серверы DNS не отвечают: последняя ошибка свежее последнего ответа (за 5 минут)
                    err_at = float(s.get("last_error_at") or 0)
                    if err_at > float(s.get("last_ok") or 0) and time.time() - err_at < 300:
                        v["upstream_error"] = s.get("last_error") or "?"
                    # серверы DNS не отвечают на пути «напрямую» — с адреса системы или с любого «Напрямую — адрес»
                    # (последняя проверка пути — неудачная, за 15 минут); пути — по метке (str), у адреса системы — "0"
                    paths = {"0": (s.get("direct_ok_at"), s.get("direct_fail_at")), **(s.get("addr_direct") or {})}
                    if any(_down(o, f) for o, f in paths.values()):
                        v["direct_down"] = True
                    # каждый общий сервер: время его ответа или «не отвечает» — на пути, которым идёт больше всего имён (#96)
                    v["servers"], down = self._dns_times(s.get("times"))
                    last = self._dns_last(s.get("last"), down)
                    if last:
                        v["dns_last"] = last
                    asked, bad = (int(x) for x in s.get("recent") or (0, 0))
                    if bad >= DNS_BAD_MIN and bad > asked * DNS_BAD_SHARE:
                        v["unanswered"] = round(100 * bad / asked)      # % имён за 10 минут (Ч1а.09)
                    shut = s.get("closed") or {}
                    if shut:
                        # адрес не открылся (занят): его клиентам не отвечает никто (Ч1а.03); открылся другой — остальным отвечает
                        err = Msg("dns.start_failed", detail="; ".join(f"{a}: {e}" for a, e in sorted(shut.items())))
                        if all(a in shut for a in v.get("listens") or [v.get("listen")]):
                            v.update(state="error", error=err)
                        else:
                            v.update(closed=err, addrs={p: a for p, a in (v.get("addrs") or {}).items() if a not in shut})
            except (OSError, ValueError, TypeError):
                pass
        return v

    @staticmethod
    def _dns_times(raw) -> tuple[list[dict], set]:
        """Строки серверов на «Сервере»: [{"server": запись, как вписана, "ms": время ответа | "down": True (и "refuses" — отказывает) | ни
        того, ни другого — ещё не спрашивали}] и пары (сервер, метка), о которых уже сказано «не отвечает». raw — из файла счётчиков
        dnsproxy.py: [[сервер, метка | None, мс | None, не отвечает, отказывает?], …] по порядку настроек."""
        out, down = [], set()
        for x in raw if isinstance(raw, list) else ():
            try:
                server, mark, ms, bad, no = str(x[0]), x[1], x[2], bool(x[3]), len(x) > 4 and bool(x[4])
            except (TypeError, IndexError):
                continue
            one = {"server": server}
            if bad:
                one["down"] = True
                if no:
                    one["refuses"] = True
                down.add((server, mark))
            elif isinstance(ms, (int, float)):
                one["ms"] = max(1, round(ms))
            out.append(one)
        return out, down

    def _dns_last(self, raw, said=()) -> list[dict]:
        """Серверы DNS в конце очереди своего пути (вариант В, этап 2.3, часть 2д: не ответил имени, потом своей
        проверке; раньше него отвечает следующий) — для строки на «Сервере», одна на сервер: {"own": свой DNS правила?,
        "server": сервер или запись как вписана (без адреса, который дописала панель), "paths": [{"via": "direct"} |
        {"via": "addr", "ip"} | {"via": "exit", "name"}], у своего DNS ещё "rules": [{"lists", "comment", "outbound",
        "client"?}] — правила с этой записью}. raw — из файла счётчиков dnsproxy.py: [[своя?, сервер, метка, с какого
        времени], …]; там меньше DNS_LAST_SHOW — ещё нет (на «мигающем» пути не мигать); путь, которого больше нет
        (выход удалён), — нет. said — (общий сервер, метка), о которых «не отвечает» сказано в строке самого сервера."""
        if not raw or not isinstance(raw, list):
            return []
        st = self.store.snapshot()
        exits = {nftgen.mark_for(u["num"]): u.get("name") or "" for u in st.get("upstreams") or () if "num" in u}
        addrs = {nftgen.addr_mark(k): x.get("ip") for k, x in (getattr(self, "_addr_live", None) or {}).items()}

        def path(m: int) -> dict | None:
            if not m:
                return {"via": "direct"}
            if m in addrs:
                return {"via": "addr", "ip": addrs[m]}
            if m in exits:
                return {"via": "exit", "name": exits[m]}
            return None

        def rules_with(entry: str) -> list[dict]:
            names = {c["public_key"]: c.get("name") or c.get("ip") or "" for c in getattr(self, "clients", None) or ()}
            names.update({cid: g["name"] for cid, g in (st.get("groups") or {}).items()})
            found = [(None, r) for r in (st.get("routing") or {}).get("rules") or ()]
            for pk, cp in (st.get("clients") or {}).items():
                if cp.get("rules_mode") == "custom":
                    found += [(pk, r) for r in cp.get("rules") or ()]
            out = []
            for pk, r in found:
                if r.get("enabled", True) and entry in (r.get("dns") or ()):
                    one = {"lists": list(r.get("lists") or ()), "comment": r.get("comment") or "",
                           "outbound": r.get("outbound") or ""}
                    if pk:
                        one["client"] = names.get(pk) or pk[:8]
                    out.append(one)
            return out
        now, groups = time.time(), {}
        for x in raw:
            try:
                own, entry, mark, since = bool(x[0]), str(x[1]), int(x[2]), float(x[3])
            except (TypeError, ValueError, IndexError):
                continue
            p, no = path(mark), len(x) > 4 and bool(x[4])
            if p is None or now - since < DNS_LAST_SHOW or not own and (entry, mark) in said:
                continue
            g = groups.get((own, entry, no))
            if g is None:
                g = groups[(own, entry, no)] = {"own": own, "server": entry, **({"refuses": True} if no else {}), "paths": []}
                if own:
                    g["rules"] = rules_with(entry)
            if p not in g["paths"]:
                g["paths"].append(p)
        return list(groups.values())


def _down(ok_at, fail_at) -> bool:
    """Последняя попытка — неудачная, и не раньше 15 минут назад."""
    f = float(fail_at or 0)
    return f > float(ok_at or 0) and time.time() - f < 900


def _allows_nothing(pol: dict) -> bool:
    """У клиента с «По умолчанию — Блокировать» нет ни одного действующего правила, ведущего не в «Блокировать». По настройке, а не
    по тому, что работает сейчас: правило с лежащим выходом, пустым ещё списком или кончившимся лимитом — разрешающее."""
    return not any(r.get("balance") or r.get("outbound") != "block" for r in pol["rules"])


def _system(route) -> bool:
    """Путь запросов DNS — «напрямую» с адреса системы (метка 0): только на нём адрес имени сервиса DNS ищет панель."""
    return bool(route) and not route.get("mark")

"""Управление сервером AWG: клиенты (пользователи) и параметры туннеля.

Все изменения делаются под общей блокировкой движка: читаем конфиг цели,
меняем, записываем атомарно и применяем — `awg syncconf` для пиров, перезапуск
интерфейса для серверных параметров (порт, S1–S4, H1–H4, ключ защиты заголовков).
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
import secrets
import subprocess
import time

from . import awgserver, config, cps, dnsaddr, dohttp, hostnet, srcaddr, system
from .awgserver import ServerConf
from .i18n import Msg, MsgError

log = logging.getLogger("awgr.users")

DEFAULT_DNS = ["1.1.1.1", "1.0.0.1"]


def client_dns(s: dict) -> list[str]:
    """DNS для клиентов. В туннеле только IPv4, поэтому IPv6-адреса (сохранённые до 1.6.0)
    в конфиги не попадают: такой DNS у клиента не ответит."""
    dns = [d for d in s.get("client_dns") or [] if ":" not in d]
    return dns or DEFAULT_DNS


DNS_ENC = ("doh", "dot", "plain")


def dns_encrypt(s: dict) -> str:
    """Шифрование запросов DNS на сервере: doh (по умолчанию), dot или plain."""
    v = s.get("panel_dns_enc")
    return v if v in DNS_ENC else "doh"


def panel_dns_addr(sc: ServerConf) -> str | None:
    """Адрес сервера в туннеле (на нём слушает DNS панели): IPv4 из Address сервера."""
    for a in re.split(r"[,\s]+", sc.get("Address") or ""):
        try:
            ip = ipaddress.ip_interface(a)
        except ValueError:
            continue
        if ip.version == 4:
            return str(ip.ip)
    return None


def profile_dns(s: dict, sc: ServerConf, live: str | None = None) -> list[str]:
    """DNS в конфиге клиента. С DNS панели — сначала адрес сервера в туннеле, вторым — первый сервер из настроек:
    система клиента спрашивает его, когда первый не ответил, а с 1.25.0 (П5) и его запрос сервер перенаправляет на DNS
    на сервере — мимо выхода имена не уходят. Второй остаётся для «Вернуть всё напрямую» при остановке панели.
    live — адрес, на котором DNS панели уже слушает (с интерфейса); пока его нет — из Address сервера."""
    dns = client_dns(s)
    addr = (live or panel_dns_addr(sc)) if s.get("panel_dns") else None
    return [addr] + [d for d in dns if d != addr][:1] if addr else dns


DEFAULT_MTU = 1376
NAME_MAX = 60


class UserError(MsgError):
    pass


TUNNEL_NAME = re.compile(r"[A-Za-z0-9_=+.-]{1,15}")


def conf_label(pk: str) -> str:
    """Название подключения у клиента — 8 цифр из его ключа (1.22.0, решение владельца): одно и то же при
    каждом скачивании, у разных клиентов разное, и без имени, которое клиенту дал владелец панели. Подходит
    приложениям AmneziaWG и WireGuard: имя туннеля у них — [A-Za-z0-9_=+.-]{1,15}."""
    num = int.from_bytes(hashlib.sha256(pk.encode()).digest()[:8], "big") % 10 ** 8
    return f"{num:08d}"


def conf_filename(pk: str) -> str:
    """Имя файла конфига = имя туннеля в приложениях AmneziaWG и WireGuard."""
    return conf_label(pk) + ".conf"


EXTRA_HOSTS_MAX = 16
_HOSTNAME = re.compile(r"(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}")


# ---- клиентские настройки сервера: одна проверка для формы «Сервер» (update_server) и для резервной копии
def server_of(t, proto: str = "awg"):
    """Сервер протокола: в режиме контейнера (1.27.0) цель — маршрутизатор, а сервер — его вход (Target.server);
    WireGuard — его вход (этап 2.2) или None."""
    return system.server_of(t, proto)


WG_MTU = 1420                   # Р5: клиентам WireGuard (своя настройка на «Сервере» — этап 2.3)
WG_KEEPALIVE = "25"
PROTOS = ("awg", "wg")


def check_flag(v) -> bool:
    """Галочка: только true/false ("no" строкой включила бы настройку)."""
    if not isinstance(v, bool):
        raise UserError(Msg("err.bad_value"))
    return v


def check_public_host(v) -> str:
    """Внешний адрес сервера (адрес панели, сертификата и клиентов): IPv4, IPv6 (можно в []) или домен; "" — нет.
    Та же проверка вида, что у дополнительных адресов (Л4.04): раньше проверялся только набор знаков, и «1.2.3.4:51820»,
    «a:b», «-» сохранялись — а такой адрес можно выбрать клиенту, и его конфиг не подключится. Сохранённые значения не
    перепроверяются."""
    h = str(v or "").strip()
    if not h:
        return ""
    h = h.strip("[]")
    try:
        return str(ipaddress.ip_address(h.replace("%", " ")))     # без зоны IPv6: в ней ipaddress пропускает любой текст
    except ValueError:
        if not _HOSTNAME.fullmatch(h):
            raise UserError(Msg("srv.bad_host")) from None
    return h


def check_client_dns(value, old_v6: bool = False) -> list[str]:
    """DNS для клиентов: не больше четырёх IPv4 — строкой (через запятую или пробел) или списком. В туннеле только
    IPv4: IPv6 — ошибка, а в копиях до 1.6.0 (old_v6) такие адреса молча пропускаются."""
    if isinstance(value, list):
        items = [str(d).strip() for d in value]
    elif old_v6:                   # в копии DNS всегда списком
        raise UserError(Msg("err.bad_value"))
    else:
        items = re.split(r"[,\s]+", str(value or ""))
    out = []
    for d in filter(None, items):
        try:
            a = ipaddress.ip_address(d)
        except ValueError:
            raise UserError(Msg("srv.bad_dns", value=d)) from None
        if a.version != 4:
            if old_v6:
                continue
            raise UserError(Msg("srv.dns_v6", value=d))
        out.append(d)
    return out[:4]


def check_dns_enc(v) -> str:
    """Как DNS на сервере спрашивает дальше: doh | dot | plain."""
    if v not in DNS_ENC:
        raise UserError(Msg("srv.bad_dns_enc"))
    return v


def check_fallback_dns(v) -> list[str]:
    """Запасной DNS пути «напрямую» (1.25.0): до двух записей, как у своего DNS правила — IPv4, «https://…», «tls://…»."""
    try:
        return dnsaddr.entries(v)
    except dnsaddr.DnsAddrError as e:
        raise UserError(Msg("srv.fallback_dns_many", n=dnsaddr.MAX) if e.why == "many"
                        else Msg("srv.bad_fallback_dns", value=e.value)) from None


def check_mtu(v) -> int:
    """MTU в конфигах клиентов: 1100 … 1500."""
    try:
        mtu = int(v)
    except (TypeError, ValueError, OverflowError):
        raise UserError(Msg("srv.bad_mtu")) from None
    if not 1100 <= mtu <= 1500:
        raise UserError(Msg("srv.bad_mtu"))
    return mtu


def check_keepalive(v) -> str:
    """PersistentKeepalive клиентов: секунды или диапазон «15-25» (панель выбирает число в нём); "" — сама."""
    ka = str(v if v is not None else "").strip()
    m = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", ka) if ka else None
    # предел WireGuard — 65535 с; «35-25» (от большего к меньшему) — тоже ошибка, а не конфиг, который телефон не примет
    if ka and (not m or int(m.group(1)) > 65535 or (m.group(2) and not int(m.group(1)) <= int(m.group(2)) <= 65535)):
        raise UserError(Msg("srv.bad_keepalive"))
    return ka


def parse_extra_hosts(value) -> list[str]:
    """Дополнительные внешние адреса сервера (#37): IPv4, IPv6 или домен; строкой (через запятую, пробел,
    перевод строки) или списком строк. Не больше EXTRA_HOSTS_MAX, повторы убираются."""
    if isinstance(value, str):
        items = re.split(r"[,\s]+", value)
    elif isinstance(value, list) and all(isinstance(x, str) for x in value):
        items = value
    else:
        raise UserError(Msg("err.bad_value"))
    out = []
    for raw in items:
        h = raw.strip().strip("[]")
        if not h:
            continue
        try:
            h = str(ipaddress.ip_address(h.replace("%", " ")))     # без зоны IPv6: в ней ipaddress пропускает любой текст
        except ValueError:
            if not _HOSTNAME.fullmatch(h):
                raise UserError(Msg("srv.bad_extra_host", value=raw.strip()[:60])) from None
            h = h.lower()
        if h not in out:
            out.append(h)
    if len(out) > EXTRA_HOSTS_MAX:
        raise UserError(Msg("srv.extra_hosts_max", n=EXTRA_HOSTS_MAX))
    return out


class ServerManager:
    def __init__(self, engine):
        self.e = engine
        self._pub_cache: dict[str, str] = {}

    # --------------------------------------------------------------- чтение
    def _target(self, proto: str = "awg") -> system.Target:
        """Сервер протокола: AmneziaWG (в режиме контейнера с 1.27.0 — вход, а не маршрутизатор: Target.server) или
        WireGuard (его вход, этап 2.2; не работает — ошибка)."""
        t = self.e.target
        if not t or not t.exists:
            raise UserError(Msg("srv.no_server"))
        if proto == "wg":
            w = server_of(t, "wg")
            if w is None:
                raise UserError(Msg("srv.no_wg"))
            return w
        return server_of(t)

    def _owner(self, pk: str) -> system.Target:
        """Сервер, на котором записан клиент: протокол клиента — это сервер, где он есть (С14). Нигде нет — AmneziaWG
        (дальше — «не найден», как раньше)."""
        t = self._target()
        w = server_of(self.e.target, "wg")
        if w is not None:
            try:
                sc, _ = self.load(t, names=False)
                if sc.peer(pk) is None and self.load(w, names=False)[0].peer(pk) is not None:
                    return w
            except UserError:
                pass
        return t

    def load(self, t: system.Target, names: bool = True) -> tuple[ServerConf, list[dict]]:
        """names=False — без clientsTable (личные настройки клиентов, когда имена прочитать не удалось, Л10.07)."""
        t = server_of(t)
        text = t.read_file(t.conf_path)
        if text is None:
            raise UserError(Msg("srv.no_server"))
        rows = awgserver.parse_clients_table(t.read_file(t.clients_table_path)) if names else []
        return awgserver.parse(text), rows

    def server_pub(self, sc: ServerConf) -> str:
        priv = sc.get("PrivateKey")
        if priv not in self._pub_cache:
            self._pub_cache[priv] = system.pubkey(priv) if not config.DRY_RUN else \
                "DEMOserverPUBLICkey0000000000000000000000000="
        return self._pub_cache[priv]

    def public_host(self, st: dict) -> str:
        return st["settings"].get("public_host") or config.PUBLIC_HOST or ""

    def client_host(self, st: dict, pk: str | None = None) -> str:
        """Адрес сервера в конфигах клиентов: свой у клиента (pk), иначе выбранный IPv4/IPv6 или внешний адрес.
        Отдельно от public_host — тот же адрес у панели и её сертификата."""
        own = (st.get("chost") or {}).get(pk) if pk else None
        return own or st["settings"].get("client_host") or self.public_host(st)

    def host_choices(self, st: dict) -> list[str]:
        """Адреса, из которых клиенту выбирают свой (#37): основной, выбранный для всех и дополнительные с
        вкладки «Сервер». Меняется только адрес, к которому подключается клиент, — не адрес выхода в интернет."""
        s = st["settings"]
        out = []
        for h in (self.public_host(st), s.get("client_host"), *(s.get("extra_hosts") or [])):
            if h and h not in out:
                out.append(h)
        return out

    def host_addrs(self, port: int) -> dict:
        """Найденные адреса сервера для выбора на вкладке «Сервер»."""
        if config.DRY_RUN:
            return {"v4": self.e.public_v4 or "203.0.113.10", "v6": ["2001:db8:42::10"], "v6_listen": True}
        return {"v4": self.e.public_v4, "v6": hostnet.global_ipv6(),
                "v6_listen": hostnet.udp6_listening(port)}

    def _dns_live(self) -> str | None:
        """Адрес, на котором сейчас слушает DNS панели (None — не запущен)."""
        d = getattr(self.e, "dns_state", None) or {}
        return d.get("listen") if d.get("state") == "on" else None

    def profile(self, st: dict, sc: ServerConf, pk: str | None = None, proto: str = "awg") -> awgserver.ClientProfile:
        s = st["settings"]
        params = sc.params()
        if proto == "wg":
            # клиент обычного WireGuard: MTU 1420 и keepalive 25 (Р5); свои поля на «Сервере» — этап 2.3
            return awgserver.ClientProfile(host=self.client_host(st, pk) or "SERVER_IP", port=sc.port,
                                           server_pub=self.server_pub(sc), dns=profile_dns(s, sc, self._dns_live()),
                                           mtu=WG_MTU, keepalive=WG_KEEPALIVE)
        return awgserver.ClientProfile(
            host=self.client_host(st, pk) or "SERVER_IP",
            port=sc.port,
            server_pub=self.server_pub(sc),
            dns=profile_dns(s, sc, self._dns_live()),
            mtu=int(s.get("client_mtu") or DEFAULT_MTU),
            keepalive=s.get("client_keepalive") or awgserver.default_keepalive(params),
        )

    def list_clients(self, t: system.Target, names: bool = True) -> list[dict]:
        """Клиенты для движка и интерфейса: конфиг + clientsTable + живые данные. names=False — без clientsTable.
        Клиенты обоих серверов (этап 2.2): proto — сервер, где клиент записан; клиенты WireGuard — после AmneziaWG, и
        их сервер, который не читается, не мешает списку AmneziaWG. Клиенты WireGuard — из файлов его сервера на диске
        (t.wg_files), пока подсеть известна (t.wg_net): при любом состоянии контейнера или службы — перезапуск, запуск
        панелью, Docker не ответил; живые данные — только у работающего (server_of(t, "wg")). Иначе в такой проход
        правила стояли с его подсетью, но без личных «Блокировать» и выходов его клиентов (проверка Ц, Ц1-02, Ц2-01).
        Файлов нет (подделки тестов) — как раньше, у работающего."""
        out = self._list_one(server_of(t), names, "awg")
        w = server_of(t, "wg")
        files = getattr(t, "wg_files", None) if isinstance(getattr(t, "wg_net", None), str) else None
        src = files if isinstance(files, system.Target) else w
        if src is not None:
            try:
                out += self._list_one(src, names, "wg", live_from=w)
            except Exception as e:  # noqa: BLE001
                log.warning("WireGuard clients: %s", e)
        return out

    def _list_one(self, srv: system.Target, names: bool, proto: str, live_from=False) -> list[dict]:
        """live_from — чей dump брать (False — самого srv; None — ничей: сервер не работает, живых данных нет)."""
        sc, rows = self.load(srv, names)
        names = {r["clientId"]: r.get("userData") or {} for r in rows}
        src = srv if live_from is False else live_from
        try:
            live = src.dump() if src is not None else {}
        except Exception as e:  # noqa: BLE001
            log.warning("%s", e)
            live = {}
        keys = self.e.store.peek(lambda s: set(s.get("keys") or {}))     # только у кого есть конфиг: без копии всего
        out = []
        for p in sc.peers:
            ud = names.get(p.public_key, {})
            out.append({
                "public_key": p.public_key, "ip": p.ip, "enabled": p.enabled,
                "name": ud.get("clientName") or "", "created": ud.get("creationDate") or "",
                "live": live.get(p.public_key) if p.enabled else None,
                "has_config": p.public_key in keys, "proto": proto,
            })
        return out

    # ------------------------------------------------------------ применение
    def _write(self, t: system.Target, sc: ServerConf, rows: list[dict] | None = None,
               restart: bool = False, port: tuple[int, int] | None = None) -> None:
        """port — (прежний, новый) при смене порта: контейнер для него пересоздаётся (Target.change_port)."""
        t = server_of(t)
        old_conf = t.read_file(t.conf_path)
        old_rows = t.read_file(t.clients_table_path) if rows is not None else None
        if rows is not None and awgserver.clients_table_odd(old_rows):
            # файл имён не разбирался целиком (оборвана запись, ручная правка): переписали бы тем, что поняли, и имена
            # прежних клиентов пропали бы и в панели, и в приложении AmneziaVPN — сначала копия рядом (Л4.10)
            keep = f"{t.clients_table_path}.broken-{time.strftime('%Y%m%d-%H%M%S')}"
            t.write_file(keep, old_rows, 0o600)
            self.e.event("warn", Msg("ev.clients_table_kept", file=keep))
        if t.kind == "host" and awgserver.drop_save_config(sc):
            self.e.event("warn", Msg("ev.saveconfig_off"))
        t.write_file(t.conf_path, sc.render())
        if rows is not None:
            t.write_file(t.clients_table_path, awgserver.render_clients_table(rows), 0o644)
        if port:
            try:
                t.change_port(port[0], port[1], old_conf)
            except system.SysError as e:
                if t.kind != "container":           # контейнер сам вернул прежний конфиг вместе с собой
                    self._put_back(t, old_conf, None)
                    t.restart()
                if getattr(e.msg, "key", None) == "srv.port_mark":     # отметку не записать — смены не было (Л0.01)
                    raise UserError(e.msg) from None
                raise UserError(Msg("srv.port_failed", port=port[1])) from None
            if isinstance(t, system.HostTarget):
                # в ufw — только после удачной смены: порт, занятый другой программой, оставался открытым в ufw, и та
                # программа становилась видна из интернета (Л10.06). Прежний порт не закрываем: установщик открывает его
                # без пометки, и закрыть можно чужое правило
                system.open_firewall_udp(t, port[1])
            self.e.trigger()
            return
        if restart:
            try:
                t.restart()
                up = getattr(t, "stays_up", lambda: True)()
            except (system.SysError, subprocess.TimeoutExpired, OSError) as e:
                # на хосте отказ `systemctl restart` (awg-quick up не принял значение сразу) — исключение, а не
                # «поднялся и упал»: без этой ветки прежние настройки не возвращались, VPN лежал у всех (Т9)
                if old_conf is None:
                    raise
                log.warning("restart with the new settings: %s", e)
                up = False
            if old_conf is not None and not up:
                # новые настройки сервер не принял (значение, которое AmneziaWG не берёт, Л4.08): прежние обратно, как у
                # смены порта, — иначе VPN не работал ни у кого, а панель перезапускала сервер по кругу
                log.warning("the AWG server did not come up with the new settings: the previous config is back")
                self._put_back(t, old_conf, old_rows)
                try:
                    t.restart()
                except Exception as e:  # noqa: BLE001
                    log.warning("restart with the previous config: %s", e)
                self.e.trigger()
                raise UserError(Msg("srv.restart_failed"))
        else:
            try:
                t.sync(sc)
            except Exception:
                # Интерфейс остался прежним — прежними возвращаем и файлы: иначе панель показывала бы клиента
                # отключённым (или удалённым), а его пир работал бы дальше до перезапуска сервера.
                self._put_back(t, old_conf, old_rows)
                raise
            try:
                self.e.clients = self.list_clients(self.e.target or t)     # клиенты обоих серверов
            except Exception:  # noqa: BLE001
                pass
        self.e.trigger()

    @staticmethod
    def _put_back(t: system.Target, conf: str | None, rows: str | None) -> None:
        try:
            if conf is not None:
                t.write_file(t.conf_path, conf)
            if rows is not None:
                t.write_file(t.clients_table_path, rows, 0o644)
        except OSError as e:
            log.warning("could not put the server config back: %s", e)

    # ---------------------------------------------------------------- клиенты
    def add_client(self, name: str, proto: str = "awg") -> str:
        """proto — сервер нового клиента: "awg" или "wg" (обычный WireGuard, этап 2.2; в интерфейсе — этап 3.2)."""
        name = (name or "").strip()[:NAME_MAX]
        if not name:
            raise UserError(Msg("err.name_required"))
        if proto not in PROTOS:
            raise UserError(Msg("err.bad_value"))
        with self.e.lock:
            t = self._target(proto)
            sc, rows = self.load(t)
            priv, pub = system.genkey() if not config.DRY_RUN else _demo_keypair()
            ip = sc.next_ip()
            sc.peers.append(awgserver.Peer(pub, t.psk_for_new_client(), f"{ip}/32"))
            rows.append({"clientId": pub, "userData": {
                "clientName": name, "creationDate": awgserver.amnezia_date()}})

            def keep(st):
                st.setdefault("keys", {})[pub] = priv
                # сообщить, когда клиент подключится впервые (limits.first_seen)
                st.setdefault("await_first", {})[pub] = time.time()
                # личная ссылка (и приглашение в бота по тому же ключу) — сразу у каждого нового клиента (1.22.0)
                st.setdefault("shares", {})[secrets.token_urlsafe(18)] = {"pk": pub, "created": time.time()}

            def undo(st):
                st.get("keys", {}).pop(pub, None)
                st["shares"] = {k: v for k, v in st.get("shares", {}).items() if v.get("pk") != pub}
            self.e.store.mutate(keep)
            try:
                self._write(t, sc, rows)
            except Exception:
                self.e.store.mutate(undo)
                raise
            self.e.event("info", Msg("ev.user_added", name=name, ip=ip))
            return pub

    def update_client(self, pk: str, name: str | None = None, enabled: bool | None = None) -> None:
        with self.e.lock:
            t = self._owner(pk)
            sc, rows = self.load(t)
            p = sc.peer(pk)
            if not p:
                raise UserError(Msg("err.not_found"))
            if name is not None:
                name = name.strip()[:NAME_MAX]
                if not name:
                    raise UserError(Msg("err.name_required"))
                row = next((r for r in rows if r["clientId"] == pk), None)
                if row:
                    row.setdefault("userData", {})["clientName"] = name
                else:
                    rows.append({"clientId": pk, "userData": {
                        "clientName": name, "creationDate": awgserver.amnezia_date()}})
            switched = enabled is not None and p.enabled != bool(enabled)
            if switched:
                p.enabled = bool(enabled)
            self._write(t, sc, rows)
            if switched:        # после записи: о несостоявшемся отключении журнал и Telegram не сообщают
                self.e.event("info", Msg("ev.user_enabled" if p.enabled else "ev.user_disabled",
                                         name=self._name(rows, pk)))

    def set_enabled_many(self, wanted: dict[str, bool]) -> set[str]:
        """Включить или выключить многих клиентов одной записью файлов сервера и одним awg syncconf (сроки и
        лимиты, enforce): по одному тысяча клиентов с общим сроком отключалась около 25 с, и всё это время
        добавить клиента было нельзя. → ключи, которые теперь в нужном состоянии (уже были — тоже)."""
        if not wanted:
            return set()
        with self.e.lock:
            done = set()
            # у каждого сервера — одна запись своих файлов и один syncconf (клиенты WireGuard — этап 2.2)
            servers = [self._target()] + [w for w in [server_of(self.e.target, "wg")] if w is not None]
            for t in servers:
                try:
                    sc, rows = self.load(t)
                except UserError:
                    if t is servers[0]:
                        raise
                    continue
                switched = []
                for pk, on in wanted.items():
                    p = sc.peer(pk)
                    if not p:
                        continue
                    if p.enabled != bool(on):
                        p.enabled = bool(on)
                        switched.append(p)
                    done.add(pk)
                if switched:
                    self._write(t, sc, rows)
                for p in switched:     # после записи: о несостоявшемся отключении журнал и Telegram не сообщают
                    self.e.event("info", Msg("ev.user_enabled" if p.enabled else "ev.user_disabled",
                                             name=self._name(rows, p.public_key)))
            return done

    def delete_client(self, pk: str) -> None:
        with self.e.lock:
            t = self._owner(pk)
            sc, rows = self.load(t)
            if not sc.peer(pk):
                raise UserError(Msg("err.not_found"))
            name = self._name(rows, pk)
            sc.peers = [p for p in sc.peers if p.public_key != pk]
            rows = [r for r in rows if r["clientId"] != pk]
            self._write(t, sc, rows)

            def forget(st):
                st.get("keys", {}).pop(pk, None)
                st["clients"].pop(pk, None)
                st.get("limits", {}).pop(pk, None)
                st.get("cps", {}).pop(pk, None)
                st.get("chost", {}).pop(pk, None)
                st.get("await_first", {}).pop(pk, None)
                st["shares"] = {k: v for k, v in st.get("shares", {}).items() if v.get("pk") != pk}
            self.e.store.mutate(forget)
            self.e.event("info", Msg("ev.user_deleted", name=name))

    def client_config(self, pk: str) -> dict:
        # Без блокировки движка: файлы сервера только читаются, а пишутся целиком (os.replace), поэтому
        # прочитать «половину» нельзя. С блокировкой выдача конфига — и личная страница клиента /s/ —
        # ждала бы конца прохода движка, а он с запуском туннелей длится секунды.
        t = self._owner(pk)
        sc, rows = self.load(t)
        st = self.e.store.snapshot()
        p = sc.peer(pk)
        priv = st.get("keys", {}).get(pk)
        if not p:
            raise UserError(Msg("err.not_found"))
        if not priv:
            raise UserError(Msg("usr.no_key"))
        if getattr(t, "proto", "awg") == "wg":
            # обычный файл WireGuard (Р10): без параметров маскировки и без vpn:// — это формат приложения AmneziaVPN
            conf = awgserver.client_conf(sc, self.profile(st, sc, pk, "wg"), p, priv, None)
            return {"name": self._name(rows, pk) or p.ip, "conf": conf, "filename": conf_filename(pk), "link": None,
                    "warn_host": not self.client_host(st, pk), "proto": "wg"}
        prof = self.profile(st, sc, pk)
        override = cps.for_client(st.get("cps", {}).get(pk))      # свои I1–I5 клиента
        conf = awgserver.client_conf(sc, prof, p, priv, override)
        name = self._name(rows, pk) or p.ip
        # Название подключения — 8 цифр клиента (conf_label), и в имени файла, и в vpn:// для AmneziaVPN: ни
        # имени клиента, ни адреса сервера (его приложение и так показывает; issue #7). В .conf и QR названия
        # нет вовсе: приложения AmneziaWG берут его из имени файла или спрашивают. name — только для панели.
        return {"name": name, "conf": conf, "filename": conf_filename(pk),
                "link": awgserver.vpn_link(sc, prof, p, priv, conf, conf_label(pk), override),
                "warn_host": not self.client_host(st, pk)}

    @staticmethod
    def _name(rows: list[dict], pk: str) -> str:
        r = next((r for r in rows if r["clientId"] == pk), None)
        return ((r or {}).get("userData") or {}).get("clientName") or pk[:8]

    # -------------------------------------------------------------- сервер
    def server_view(self) -> dict:
        st = self.e.store.snapshot()
        t = self.e.target
        if not t:
            return {"exists": False}
        t = server_of(t)
        if not t.exists:
            return {"exists": False, "kind": t.kind, "can_init": t.kind == "host"}
        sc, _ = self.load(t)
        s = st["settings"]
        params = sc.params()
        net = sc.network
        return {
            "exists": True, "kind": t.kind, "iface": t.iface, "conf": t.conf_path,
            # подсеть, а не адрес сервера с маской: на хосте в Address стоит 10.8.1.1/24 (сервер — первый адрес),
            # у AmneziaVPN — 10.8.1.0/24, и «10.8.1.1/24» в поле «Подсеть» выглядело ошибкой (#26)
            "port": sc.port, "address": str(net.network) if net else "",
            "subnet_locked": bool(sc.peers) or not self.subnet_follows_conf(t),
            "subnet_lock": "clients" if sc.peers else (None if self.subnet_follows_conf(t) else "container"),
            "params": {k: sc.get(k) for k in awgserver.PARAM_ORDER},
            "param_meta": {k: {"type": v[0], "side": v[1]} for k, v in awgserver.AWG_PARAMS.items()},
            "cps_presets": cps.catalog(),
            "cps_server": cps.match(params),
            "version": awgserver.protocol_version(params),
            "public_host": self.public_host(st),
            "client_host": s.get("client_host") or "",
            "extra_hosts": s.get("extra_hosts") or [],
            "out_hosts": s.get("out_hosts") or [],          # дополнительные исходящие адреса (1.25.0)
            "out_main": srcaddr.main(st),                   # основной исходящий: "" — адрес системы
            "addrs": self.host_addrs(sc.port),
            "client_dns": client_dns(s),
            "panel_dns": bool(s.get("panel_dns")),
            "dom_filter": bool(s.get("dom_filter")),
            "docker_visible": bool(s.get("docker_visible")),      # клиенты видят контейнеры Docker (1.26.0, Л1.08)
            "panel_dns_addr": self._dns_live() or panel_dns_addr(sc),
            "panel_dns_state": self.e.dns_view(),
            "panel_dns_enc": dns_encrypt(s),
            "fallback_dns_on": bool(s.get("fallback_dns_on")),     # запасной DNS для «Напрямую» (1.25.0)
            "fallback_dns": s.get("fallback_dns") or [],
            "client_mtu": int(s.get("client_mtu") or DEFAULT_MTU),
            "client_keepalive": s.get("client_keepalive") or "",
            "keepalive_auto": awgserver.default_keepalive(params),
            "server_pub": self.server_pub(sc),
            "wg": self.wg_view(st),                     # сервер WireGuard (этап 2.2; его поля на «Сервере» — этап 2.3)
        }

    # ------------------------------------------------------------ сервер WireGuard (этап 2.2; поля «Сервера» — этап 2.3)
    def wg_view(self, st: dict | None = None) -> dict:
        """Сервер WireGuard для API: выключатель (С7), порт и подсеть из конфига на диске, работает ли он. Режим контейнера —
        вход awg-router-wg, режим хоста — служба на хосте (часть 3); демо — available: false."""
        from . import wginput
        st = st or self.e.store.snapshot()
        t = self.e.target
        out = {"available": getattr(t, "kind", None) in ("router", "host"), "on": self.e.wg_on(st)}
        if not out["available"]:
            return out
        sc = wginput.read_conf()
        w = server_of(t, "wg")
        out.update({"port": sc.port if sc else None, "address": str(sc.network.network) if sc else "",
                    "running": w is not None})
        return out

    def update_wg(self, body) -> dict:
        """Сервер WireGuard через API (`PUT /api/server` с `wg`): выключатель (С7: выключен — контейнер входа остановлен и
        без автозапуска) и порт (С9: занят — ошибка у поля, Р6; пересоздаётся только вход WireGuard — клиенты AmneziaWG и
        выходы этого не замечают; не поднялся на новом — прежний порт обратно, как у AmneziaWG). Выключенному порт
        меняется только в конфиге: включат — уже на нём. → {"wg": …, "configs": новые конфиги клиентам WireGuard нужны}."""
        from . import wginput
        if not isinstance(body, dict):
            raise UserError(Msg("err.bad_value"))
        with self.e.lock:
            t = self.e.target
            if getattr(t, "kind", None) not in ("router", "host"):
                raise UserError(Msg("srv.no_wg"))
            st = self.e.store.snapshot()
            on = check_flag(body["on"]) if "on" in body else self.e.wg_on(st)
            configs = False
            if "port" in body:
                hd = wginput.host_dir()
                sc = wginput.read_conf(hd) if hd else None
                if sc is None:
                    raise UserError(Msg("srv.no_wg"))
                try:
                    awg_port = awgserver.parse(server_of(t).read_file(server_of(t).conf_path) or "").port
                except Exception:  # noqa: BLE001
                    awg_port = None
                bad = wginput.port_problem(body["port"], sc.port, others=[awg_port])
                if bad:
                    raise UserError(bad)
                port = int(body["port"])
                if port != sc.port:
                    old = wginput.set_port(hd, port)
                    configs = True
                    if self.e.wg_on(st):
                        self._wg_port_live(t, st, hd, old, port)
                    self.e.event("warn", Msg("ev.wg_port", port=port))
            if "on" in body and on != self.e.wg_on(st):
                def apply(s):
                    s["settings"].setdefault("wg", {})
                    if not isinstance(s["settings"]["wg"], dict):
                        s["settings"]["wg"] = {}
                    s["settings"]["wg"]["on"] = on
                self.e.store.mutate(apply)
                st = self.e.store.snapshot()
                self.e._sync_wg_input(t, st)        # сразу: выключили — вход остановлен до ответа
            self.e.trigger()
            return {"wg": self.wg_view(self.e.store.snapshot()), "configs": configs}

    def _wg_port_live(self, t, st: dict, hd: str, old: str, port: int) -> None:
        """Работающий вход WireGuard — на новый порт: пересоздать только его (wginput.recreate, затем проход по входу
        WireGuard — тот же порядок, что при создании: файл стража на месте, к связи до запуска). Интерфейс не поднялся за
        RESTART_UP_SECS — прежний конфиг и прежний контейнер обратно, ошибка у поля. Режим хоста — перезапуск его службы
        (правила панели от порта не зависят), порт — в ufw, если он включён; не поднялся — прежний конфиг и перезапуск."""
        from . import wginput
        if getattr(t, "kind", None) == "host":
            w = server_of(t, "wg")
            if w is None:
                return                          # служба не работает: новый порт возьмёт её запуск (_wg_host_up)
            try:
                w.restart()
            except Exception as e:  # noqa: BLE001
                log.warning("WireGuard server on the host, port %s: %s", port, e)
            if w.stays_up():
                system.open_firewall_udp(w, port)
                return
            log.warning("WireGuard server did not come up on port %s: the previous port is back", port)
            wginput.put_back(hd, old)
            try:
                w.restart()
            except Exception as e:  # noqa: BLE001
                log.warning("WireGuard server with the previous port: %s", e)
            raise UserError(Msg("srv.port_failed", port=port))
        wginput.recreate()
        self.e._sync_wg_input(t, st)
        w = server_of(t, "wg")
        if w is not None and w.stays_up():
            return
        log.warning("WireGuard input did not come up on port %s: the previous port is back", port)
        wginput.put_back(hd, old)
        try:
            wginput.recreate()
            self.e._sync_wg_input(t, st)
        except Exception as e:  # noqa: BLE001
            log.warning("WireGuard input with the previous port: %s", e)
        raise UserError(Msg("srv.port_failed", port=port))

    @staticmethod
    def _same_subnet(value, sc: awgserver.ServerConf) -> bool:
        """В поле — подсеть (10.8.1.0/24); старое значение с адресом сервера (10.8.1.1/24) — та же подсеть."""
        try:
            return sc.network is not None and ipaddress.ip_interface(str(value)).network == sc.network.network
        except ValueError:
            return False

    @staticmethod
    def _server_address(i: ipaddress.IPv4Interface, sc: awgserver.ServerConf) -> str:
        """В поле — только подсеть: 10.66.0.5/24 значит подсеть 10.66.0.0/24. Адрес сервера в ней панель ставит
        сама в том же виде, что был: адрес сети (как у AmneziaVPN) или первый адрес (как создаёт панель)."""
        net = i.network
        old = sc.network
        if old is not None and old.ip == old.network.network_address:
            return str(net)                              # стиль AmneziaVPN: 10.66.0.0/24
        return f"{next(net.hosts())}/{net.prefixlen}"    # 10.66.0.1/24

    @staticmethod
    def subnet_follows_conf(t: system.Target) -> bool:
        """Можно ли менять подсеть: NAT контейнера должен брать её из Address конфига при
        запуске (наш start.sh). У контейнера AmneziaVPN подсеть вписана в start.sh при
        установке — после смены клиенты остались бы без интернета."""
        t = server_of(t)
        if t.kind != "container" or config.DRY_RUN:
            return True
        return "/^Address/" in (t.read_file("/opt/amnezia/start.sh") or "")

    def update_server(self, body: dict) -> dict:
        """Сохраняет настройки. Возвращает {restarted, server_side_changed, host_changed}."""
        with self.e.lock:
            t = self._target()
            sc, rows = self.load(t)
            old = sc.params()
            restart = False
            # клиентские настройки панели
            settings_patch = {}
            if "public_host" in body:
                h = check_public_host(body["public_host"])
                # пусто или то же, что PUBLIC_HOST в .env, — своей настройки нет: адрес берётся из .env
                settings_patch["public_host"] = None if not h or h.lower() == config.PUBLIC_HOST.lower() else h
            if "extra_hosts" in body:
                settings_patch["extra_hosts"] = parse_extra_hosts(body["extra_hosts"])
            cur = self.e.store.snapshot()
            if "out_hosts" in body:               # дополнительные исходящие адреса (1.25.0): только IPv4
                try:
                    settings_patch["out_hosts"] = srcaddr.parse_out_hosts(body["out_hosts"])
                except srcaddr.AddrError as e:
                    raise UserError(e.msg) from None
            if "out_main" in body:                # основной исходящий: "" — адрес системы
                m = str(body["out_main"] or "").strip()
                if m and m not in settings_patch.get("out_hosts", srcaddr.out_hosts(cur)):
                    raise UserError(Msg("srv.bad_out_main"))
                settings_patch["out_main"] = m
            elif "out_hosts" in body and srcaddr.main(cur) and srcaddr.main(cur) not in settings_patch["out_hosts"]:
                raise UserError(Msg("srv.out_main_removed", addr=srcaddr.main(cur)))   # основной — сначала другой
            if "out_hosts" in body or "extra_hosts" in body or body.get("address"):
                self._not_clients_net(sc, body, settings_patch, cur)
            if "client_host" in body:
                ch = str(body["client_host"] or "").strip().strip("[]")
                extra = settings_patch.get("extra_hosts", self.e.store.snapshot()["settings"].get("extra_hosts") or [])
                if ch and ch not in extra:               # домен — только из дополнительных адресов
                    try:
                        ch = str(ipaddress.ip_address(ch.replace("%", " ")))     # зона IPv6 — отказ, см. выше
                    except ValueError:
                        raise UserError(Msg("srv.bad_client_host")) from None
                settings_patch["client_host"] = ch
            if "client_dns" in body:
                settings_patch["client_dns"] = check_client_dns(body["client_dns"])
            for k in ("panel_dns", "dom_filter", "docker_visible"):
                if k in body:
                    settings_patch[k] = check_flag(body[k])
            if "panel_dns_enc" in body:
                settings_patch["panel_dns_enc"] = check_dns_enc(body["panel_dns_enc"])
            if "fallback_dns" in body:
                settings_patch["fallback_dns"] = check_fallback_dns(body["fallback_dns"])
            if "fallback_dns_on" in body:
                settings_patch["fallback_dns_on"] = check_flag(body["fallback_dns_on"])
            if "fallback_dns" in body or "fallback_dns_on" in body:
                fb = settings_patch.get("fallback_dns", cur["settings"].get("fallback_dns") or [])
                if settings_patch.get("fallback_dns_on", cur["settings"].get("fallback_dns_on")) and not fb:
                    raise UserError(Msg("srv.fallback_dns_empty"))
                if any(map(dnsaddr.is_h3, fb)) and not dohttp.h3_supported():
                    raise UserError(Msg("err.h3_unsupported"))      # OpenSSL панели без QUIC (А1)
                me = self._dns_live() or panel_dns_addr(sc)
                if me and any(dnsaddr.host(e) == me for e in fb):
                    raise UserError(Msg("srv.fallback_dns_self", value=me))     # спрашивал бы сам себя
                # новые имена (уже вписанные не проверяются: сохранение «Сервера» не ждёт поиска) — в сети панели:
                # запасной работает только на пути «напрямую»
                names = [n for n in dnsaddr.names(fb) if n not in dnsaddr.names(cur["settings"].get("fallback_dns"))]
                got = self.e.dns_lookup(names) if names else {}
                for n in names:
                    if n not in got:
                        raise UserError(Msg("err.dns_name", name=n))
            if "client_mtu" in body:
                settings_patch["client_mtu"] = check_mtu(body["client_mtu"])
            if "client_keepalive" in body:
                settings_patch["client_keepalive"] = check_keepalive(body["client_keepalive"])
            # браузер 1.25.0 сначала спрашивает (confirm: false), потом сохраняет (confirm: true); прежний — сохраняет
            # сразу. Спрашивает после проверки полей: ошибка в DNS — у поля, а не после «Да»
            if body.get("confirm") is False:
                ask = {}
                if "out_hosts" in body or "out_main" in body or "extra_hosts" in body:
                    ask.update(self._addr_changes(cur, settings_patch) or {})
                ask.update(self._dns_enc_ask(cur, settings_patch) or {})
                if ask:
                    return {"confirm": ask}
            # серверный конфиг
            if "params" in body:
                if body["params"] is not None and not isinstance(body["params"], dict):
                    raise UserError(Msg("err.bad_value"))      # строка или список — 400, а не 500
                new = awgserver.validate_params(body["params"] or {})
                merged = {**{k: sc.get(k) for k in awgserver.PARAM_ORDER}, **new}
                awgserver.validate_params({k: v for k, v in merged.items()})
                for k, v in new.items():
                    sc.set(k, v)
                if awgserver.server_side_changed(old, sc.params()):
                    restart = True
            raw = body.get("port") or sc.port
            # 1.5 и true int() молча делал портом 1: только целое число или строка из цифр ASCII («²» и «①» — тоже
            # «цифры» для isdigit, а int() на них падал внутренней ошибкой, Л4.03; как у validate_params)
            if isinstance(raw, bool) or not (isinstance(raw, int) or (isinstance(raw, str) and raw.strip().isascii()
                                                                    and raw.strip().isdigit())):
                raise UserError(Msg("srv.bad_port"))
            port = int(raw)
            new_port = None
            if port != sc.port:
                if not 1 <= port <= 65535:
                    raise UserError(Msg("srv.bad_port")) from None
                if port in system.AWG_RESERVED:
                    raise UserError(Msg("srv.port_dns", port=port))
                # порт сервера WireGuard (этап 2.2): одна проверка в обе стороны — Docker не опубликовал бы второй раз тот же
                # порт, и смена кончилась бы «не запустился» вместо понятной ошибки у поля (Р6)
                from . import wginput
                wsc = wginput.read_conf() if getattr(self.e.target, "kind", None) in ("router", "host") else None
                if wsc is not None and wsc.port == port:
                    raise UserError(Msg("srv.port_busy", port=port))
                new_port = (sc.port, port)
                sc.set("ListenPort", str(port))
                restart = True
            drop_nat = None
            if body.get("address") and not self._same_subnet(body["address"], sc):
                if sc.peers:
                    raise UserError(Msg("srv.subnet_locked"))
                if not self.subnet_follows_conf(t):
                    raise UserError(Msg("srv.subnet_container"))
                try:
                    i = ipaddress.ip_interface(body["address"])
                except ValueError:
                    raise UserError(Msg("srv.bad_subnet")) from None
                if i.version != 4 or i.network.prefixlen > 29:
                    raise UserError(Msg("srv.bad_subnet")) from None
                # одна проверка на обе подсети (С8): подсеть AmneziaWG не наезжает на подсеть WireGuard — протокол клиента
                # в маршрутизаторе определяется по подсети, а ответы ушли бы не тому серверу
                from . import wginput
                # и выключенного: его подсеть занята в его конфиге — включат, и подсети пересеклись бы
                wg_net = wginput.target_subnet(self.e.target)
                if wg_net and wginput.clash(str(i.network), wg_net):
                    raise UserError(Msg("srv.subnet_wg", net=wg_net))
                old_net = str(sc.network.network) if sc.network else None
                sc.set("Address", self._server_address(i, sc))
                # NAT на хосте задан в PostUp для подсети: без замены клиенты новой подсети
                # остались бы без интернета
                if t.kind == "host" and old_net and old_net != str(i.network) and \
                        awgserver.retarget_nat(sc, old_net, str(i.network)):
                    drop_nat = old_net
                restart = True
            host_before = self.client_host(self.e.store.snapshot())
            dns_before = profile_dns(self.e.store.snapshot()["settings"], sc, self._dns_live())
            if settings_patch:
                def apply(st):
                    st["settings"].update(settings_patch)
                    # DNS на сервере включили без выбора шифрования («Применить для …» шлёт только panel_dns):
                    # записать то, с которым он работает (DoH по умолчанию), — без записи Store._upgrade при
                    # следующем запуске принял бы его за включённый до 1.16.0 и поставил «Без шифрования»
                    if st["settings"].get("panel_dns") and "panel_dns_enc" not in st["settings"]:
                        st["settings"]["panel_dns_enc"] = dns_encrypt(st["settings"])
                    if st["settings"].get("public_host") is None:
                        st["settings"].pop("public_host", None)
                    if not st["settings"].get("extra_hosts"):
                        st["settings"].pop("extra_hosts", None)
                    for k in ("out_hosts", "out_main", "fallback_dns", "fallback_dns_on"):
                        if not st["settings"].get(k):
                            st["settings"].pop(k, None)
                    # адрес, которого больше нет среди выбора, у клиента снимается: он снова «как у всех»
                    keep = set(self.host_choices(st))
                    st["chost"] = {k: v for k, v in (st.get("chost") or {}).items() if v in keep}
                    # убранный исходящий адрес: где он стоял — основной; новый основной — «просто Напрямую» (переезд)
                    srcaddr.normalize(st)
                old_st = self.e.store.snapshot()
                self.e.store.mutate(apply)
                # переезд на другой основной адрес или убранный адрес — ручная смена пути: обрыв таких соединений
                reconnect = getattr(self.e, "note_change", lambda a, b: False)(old_st, self.e.store.snapshot())
            else:
                reconnect = False
            host_changed = self.client_host(self.e.store.snapshot()) != host_before
            # новые конфиги нужны, только если после сохранения «DNS на сервере» выключен: включённый перехватывает
            # обычный DNS и прежних конфигов (П5), какой бы DNS в них ни был (Л10.03)
            s_now = self.e.store.snapshot()["settings"]
            dns_changed = profile_dns(s_now, sc, self._dns_live()) != dns_before and not s_now.get("panel_dns")
            changed_conf = sc.render() != (t.read_file(t.conf_path) or "")
            if changed_conf:
                self._write(t, sc, None, restart=restart, port=new_port)
                if drop_nat:
                    t.native(["sh", "-c", awgserver.drop_nat_cmd(drop_nat)], check=False, timeout=30)
                self.e.event("info" if not restart else "warn",
                             Msg("ev.server_restarted" if restart else "ev.server_updated"))
            return {"restarted": restart and changed_conf,
                    "server_side_changed": awgserver.server_side_changed(old, sc.params()),
                    "host_changed": host_changed, "dns_changed": dns_changed, **({"reconnect": True} if reconnect else {})}

    @staticmethod
    def _not_clients_net(sc, body: dict, patch: dict, cur: dict) -> None:
        """Дополнительный исходящий или входящий IP из сети клиентов (или адрес самого сервера в ней) — ошибка у поля:
        панель добавила бы его в систему, и клиент с этим адресом остался бы без интернета (проверка 1.25.0, А5)."""
        nets = [sc.network.network] if getattr(sc, "network", None) else []
        if body.get("address"):
            try:
                nets.append(ipaddress.ip_interface(str(body["address"])).network)
            except ValueError:
                pass                              # неверную подсеть разберёт её собственная проверка ниже
        s = cur.get("settings") or {}
        for key, ips in (("srv.out_in_clients", patch.get("out_hosts", srcaddr.out_hosts(cur))),
                         ("srv.in_in_clients", patch.get("extra_hosts", s.get("extra_hosts") or []))):
            for a in ips:
                ip = srcaddr.ipv4(a) if isinstance(a, str) else None
                n = next((n for n in nets if ip and n.version == 4 and ipaddress.IPv4Address(ip) in n), None)
                if n is not None:
                    raise UserError(Msg(key, value=a, net=str(n)))

    def _dns_enc_ask(self, st: dict, patch: dict) -> dict | None:
        """«DNS на сервере» с DoH или DoT, а адрес сервера DNS шифрования не умеет (DNS страны или провайдера: DNSPod,
        Shecan), но без него отвечает — спросить до сохранения (Л2.05): иначе DNS на сервере не получал ни одного ответа.
        Вопрос, а не отказ: шифрованный DNS бывает заблокирован, и честный адрес тогда тоже «не отвечает». Спрашивается,
        только когда что-то из этого меняется (включили, другое шифрование, другие адреса)."""
        old, new = st["settings"], {**st["settings"], **patch}
        mode = dns_encrypt(new)
        if not new.get("panel_dns") or mode not in ("doh", "dot"):
            return None
        servers = client_dns(new)
        if old.get("panel_dns") and dns_encrypt(old) == mode and client_dns(old) == servers:
            return None
        bad = [a for a, (enc, plain) in getattr(self.e, "dns_probe", lambda s, m: {})(servers, mode).items()
               if plain and not enc]
        return {"dns_enc": bad, "dns_mode": mode} if bad else None

    def _addr_changes(self, st: dict, patch: dict) -> dict | None:
        """Что изменится от новых адресов, — до сохранения (вопрос в полосе «Сохранить»): убранный исходящий адрес — где
        он стоял (перейдёт на основной), смена основного — что на нём (переедет на новый), убранный входящий — у каких
        клиентов он в конфиге (им нужен новый конфиг). None — спрашивать не о чем."""
        out = {}
        old = set(srcaddr.out_hosts(st))
        if "out_hosts" in patch:
            gone = [a for a in srcaddr.out_hosts(st) if a not in patch["out_hosts"]]
            where = [m for a in gone for m in srcaddr.refs(st, a) if a != srcaddr.main(st)]
            if where:
                out["removed"] = where
        if "out_main" in patch and patch["out_main"] != srcaddr.main(st) and \
                (not patch["out_main"] or patch["out_main"] in patch.get("out_hosts", old)):
            moved = srcaddr.refs(st, srcaddr.main(st) or srcaddr.SYSTEM)
            if moved:
                out["moved"] = moved
                sys_v4 = getattr(self.e, "system_v4", lambda: None)() or srcaddr.SYSTEM
                out["from"] = srcaddr.main(st) or sys_v4
                out["to"] = patch["out_main"] or sys_v4
        if "extra_hosts" in patch:
            kept = set(self.host_choices({**st, "settings": {**st["settings"], **patch}}))
            names = {pk: (st["clients"].get(pk) or {}).get("name") or pk[:8] for pk in st.get("chost") or {}}
            lost = [Msg("ref.client", client=names[pk]) for pk, h in (st.get("chost") or {}).items() if h not in kept]
            if lost:
                out["clients"] = lost
        return {k: (v[:8] if isinstance(v, list) else v) for k, v in out.items()} | \
            {f"{k}_n": len(v) for k, v in out.items() if isinstance(v, list)} if out else None

    def upgrade_masking(self, t: system.Target) -> None:
        """Один раз на сервер: старый I1 AmneziaVPN → новый DNS-ответ icloud.com."""
        with self.e.lock:
            sc, _ = self.load(t)
            if awgserver.upgrade_i1(sc):
                self._write(t, sc)
                self.e.event("info", Msg("ev.cps_upgraded"))

    def regenerate_params(self) -> dict[str, str]:
        """Новые параметры обфускации (не применяет — возвращает для формы)."""
        return awgserver.generate_params(True)

    def init_host(self, port: int, subnet: str) -> None:
        with self.e.lock:
            t = self.e.target
            if not isinstance(t, system.HostTarget):
                raise UserError(Msg("srv.init_only_host"))
            if not 1 <= port <= 65535:
                raise UserError(Msg("srv.bad_port")) from None
            if port in system.AWG_RESERVED:
                raise UserError(Msg("srv.port_dns", port=port))
            try:
                ipaddress.ip_network(str(subnet), strict=False)
            except ValueError:
                raise UserError(Msg("err.bad_value")) from None       # раньше — ошибка 500
            system.init_host_server(t, port, subnet, awgserver.generate_params(True))
            self.e.event("info", Msg("ev.server_created", port=port))
            self.e.trigger()


def _demo_keypair() -> tuple[str, str]:
    import base64
    import secrets
    return (base64.b64encode(secrets.token_bytes(32)).decode(),
            base64.b64encode(secrets.token_bytes(32)).decode())


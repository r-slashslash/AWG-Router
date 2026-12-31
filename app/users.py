"""Управление сервером AWG: клиенты (пользователи) и параметры туннеля.

Все изменения делаются под общей блокировкой движка: читаем конфиг цели,
меняем, записываем атомарно и применяем — `awg syncconf` для пиров, перезапуск
интерфейса для серверных параметров (порт, S1–S4, H1–H4, ключ защиты заголовков).
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import http.client
import ipaddress
import logging
import re
import secrets
import subprocess
import time

from . import awgconf, awgserver, config, cps, dnsaddr, groups, hostnet, inaddr, protos, srcaddr, system
from .awgserver import ServerConf
from .i18n import Msg, MsgError, msg_of

log = logging.getLogger("awgr.users")

DEFAULT_DNS = ["1.1.1.1", "1.0.0.1"]


def client_dns(s: dict) -> list[str]:
    """«Серверы DNS» — по порядку, как вписаны (dnsaddr: IPv4, https://…, tls://…; #96); не вписано ничего — DEFAULT_DNS. В туннеле
    только IPv4, поэтому IPv6-адреса (сохранённые до 1.6.0) пропускаются: такой DNS у клиента не ответит."""
    dns = [d for d in s.get("client_dns") or [] if "://" in d or ":" not in d]
    return dns or list(DEFAULT_DNS)


def dns_ips(s: dict) -> list[str]:
    """Из «Серверов DNS» — только цифры: их понимают конфиги клиентов и программа входа SOCKS5 («DNS на сервере» выключен, без
    шифрования). Без «DNS на сервере» хоть одни цифры есть всегда (check_dns_pair) — DEFAULT_DNS здесь только у пустого поля."""
    return [d for d in client_dns(s) if dnsaddr.address(d) == d] or list(DEFAULT_DNS)


DNS_ENC = ("doh", "dot", "plain")


def dns_encrypt(s: dict) -> str:
    """Шифрование запросов DNS на сервере: doh (по умолчанию), dot или plain."""
    v = s.get("panel_dns_enc")
    return v if v in DNS_ENC else "doh"


def dns_modes(s: dict) -> list[str]:
    """Какими способами спрашиваются «Серверы DNS» — по порядку, без повторов: цифры — «Шифрование запросов DNS», запись с
    именем — как вписана (#96)."""
    enc = dns_encrypt(s)
    return list(dict.fromkeys(dnsaddr.mode(d) or enc for d in client_dns(s)))


def panel_dns_addr(sc: ServerConf) -> str | None:
    """Адрес сервера в туннеле (на нём слушает DNS панели): IPv4 из Address сервера."""
    net = sc.network
    return str(net.ip) if net else None


def profile_dns(s: dict, sc: ServerConf, live: str | None = None) -> list[str]:
    """DNS в конфиге клиента. С DNS панели — **только** адрес сервера в туннеле (этап 2.4, часть 2г; вариант А владельца
    2026-12-10 17:51): Chrome в режиме «автоматически» (по умолчанию) сам переходит на DoH, если среди DNS устройства есть
    адрес из его списка известных серверов (1.1.1.1, 8.8.8.8, 9.9.9.9…), и тогда серверы и путь DNS из панели в нём не
    действовали — так делал второй адрес конфига (первый сервер из настроек; стенд части 2в, Chrome 158). Адрес — дважды:
    приложение AmneziaVPN (5.1.1.10) берёт DNS из конфига, только если в строке DNS два адреса IPv4 (файл и QR), и пустой
    второй (ссылка vpn://) заполняет своим 1.0.0.1 — то есть снова адресом Cloudflare; приложения AmneziaWG и WireGuard и
    wg-quick повтор просто не замечают. Цена (принята владельцем): второго адреса на случай «панели нет» больше нет.
    Выключен — серверы из настроек, только цифры (dns_ips). live — адрес, на котором DNS панели уже слушает (с интерфейса); пока его нет —
    из Address сервера."""
    addr = (live or panel_dns_addr(sc)) if s.get("panel_dns") else None
    return [addr, addr] if addr else dns_ips(s)


def dns_shown(dns: list[str] | None) -> list[str] | None:
    """«DNS в конфигах» на «Сервере»: адреса без повтора (адрес DNS на сервере в конфиге стоит дважды — profile_dns)."""
    return list(dict.fromkeys(dns)) if dns is not None else None


DEFAULT_MTU = 1376
NAME_MAX = 60


class UserError(MsgError):
    pass


# столько «Добавить клиента» ждёт сервер, который поднимается (этап 3.2, часть 4): как шапка и вкладка «Сервер» — до 20 с «запускается», потом «не
# работает» (engine/server.PROBLEM_AFTER); 10 с на занятом сервере с одним ядром не хватало (тестовый VPS, режим хоста — 13)
UP_SECS = 20.0
ON_SECS = 45.0              # …и протокол, включённый вместе с клиентом: контейнер или служба, интерфейс, правила (там же — до 25)
LIVE_RETRY = 60.0           # та же разница между сервером и его файлом после передачи — ещё раз не раньше (sync_live)
FAIL_SECS = 5.0             # причина известна и не проходит — дальше не ждать
_LISTEN = re.compile(r"(?im)^[ \t]*ListenPort[ \t]*=[ \t]*([0-9]{1,5})\b")
SERVER_DOWN = {"awg": "srv.no_awg", "wg": "srv.no_wg", "socks": "srv.no_socks"}
# порт сервера занят другой программой — слова Docker (28 и новее, с docker-proxy, из своего списка портов)
BUSY_AT = re.compile(r":(\d{1,5})(?:/udp)?(?:: bind)?(?: failed)?: (?:address already in use|port is already allocated)")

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


# служебные сети, в которых адрес клиента не работает ни на одном сервере: «эта сеть», петля, адреса без DHCP (там же служебный
# адрес облака), групповые, зарезервированные и широковещательный. Публичные и 100.64.0.0/10 — можно: так делают нарочно
NOT_FOR_CLIENTS = tuple(ipaddress.ip_network(x) for x in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"))


def subnet_shape_ok(net) -> bool:
    """Подсеть клиентов сервера: IPv4, не уже /29 (адрес сервера, клиенты, адреса сети и широковещания), не шире /8 и не в
    служебных сетях (NOT_FOR_CLIENTS; Ч2а6.05: с 127.x и 224.x сервер «работал», а интернета у клиентов не было). Одна проверка
    — у поля подсети на «Сервере» и в форме «Создать сервер» (_subnet_ok) и у подсети каждого сервера из копии (api/backup)."""
    if isinstance(net, ipaddress.IPv4Interface):
        net = net.network
    return isinstance(net, ipaddress.IPv4Network) and 8 <= net.prefixlen <= 29 and \
        not any(net.overlaps(x) for x in NOT_FOR_CLIENTS)


WG_MTU = protos.DEFAULT_MTU["wg"]               # Р5: клиентам WireGuard по умолчанию (своё поле — settings.wg.client_mtu)
WG_KEEPALIVE = protos.DEFAULT_KEEPALIVE["wg"]
PROTOS = protos.PROTOS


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
    """«Серверы DNS»: до четырёх записей (dnsaddr: IPv4, https://…, tls://…) — строкой (через запятую или пробел) или списком. В
    туннеле только IPv4: IPv6 — ошибка, а в копиях до 1.6.0 (old_v6) такие адреса молча пропускаются. Вписано больше — первые
    четыре, как и раньше (в форме и в копии одинаково — владелец 2026-11-16)."""
    if isinstance(value, list):
        items = [str(d).strip() for d in value]
    elif old_v6:                   # в копии DNS всегда списком
        raise UserError(Msg("err.bad_value"))
    else:
        items = re.split(r"[,\s]+", str(value or ""))
    items = [d for d in items if d and not (old_v6 and _is_v6(d))]
    try:
        return dnsaddr.entries(items, len(items), shared=True)[:dnsaddr.SHARED_MAX]
    except dnsaddr.DnsAddrError as e:
        key = {"v6": "srv.dns_v6", "h3": "srv.dns_h3"}.get(e.why, "srv.bad_dns")
        raise UserError(Msg(key, value=e.value)) from None


def _is_v6(s: str) -> bool:
    try:
        return ipaddress.ip_address(s).version == 6
    except ValueError:
        return False


def check_dns_pair(s: dict) -> None:
    """Без «DNS на сервере» клиенты спрашивают серверы сами, а они понимают только цифры: записей цифрами нет — отказ, а не молча
    1.1.1.1 вместо вписанного (#96)."""
    dns = s.get("client_dns") or []
    if dns and not s.get("panel_dns") and not any(map(dnsaddr.is_plain, dns)):
        raise UserError(Msg("srv.dns_need_ip"))


def check_dns_enc(v) -> str:
    """Как DNS на сервере спрашивает дальше: doh | dot | plain."""
    if v not in DNS_ENC:
        raise UserError(Msg("srv.bad_dns_enc"))
    return v


def check_mtu(v) -> int:
    """MTU в конфигах клиентов: 1100 … 1500."""
    try:
        mtu = int(v)
    except (TypeError, ValueError, OverflowError):
        raise UserError(Msg("srv.bad_mtu")) from None
    if not 1100 <= mtu <= 1500:
        raise UserError(Msg("srv.bad_mtu"))
    return mtu


def check_keepalive(v, ranges: bool = True) -> str:
    """PersistentKeepalive клиентов: секунды или диапазон «15-25» (панель выбирает число в нём); "" — сама. У обычного
    WireGuard (ranges=False, Р5) — только одно число: диапазон «25-35» — придумка AmneziaWG."""
    ka = str(v if v is not None else "").strip()
    m = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?" if ranges else r"([0-9]{1,5})()", ka) if ka else None
    # предел WireGuard — 65535 с; «35-25» (от большего к меньшему) — тоже ошибка, а не конфиг, который телефон не примет
    if ka and (not m or int(m.group(1)) > 65535 or (m.group(2) and not int(m.group(1)) <= int(m.group(2)) <= 65535)):
        # у обычного WireGuard — без «или диапазон»: его подсказка на «Сервере» о диапазоне не говорит (этап 2.3, часть 4)
        raise UserError(Msg("srv.bad_keepalive" if ranges else "srv.bad_keepalive_one"))
    return ka


def check_socks_accept(v) -> dict:
    """«Принимать подключения» входа SOCKS5 (Р27, С27): {"internet", "local"} галочками (check_flag); галочки нет в запросе —
    «да», как без записи (protos.socks_accept). Обе сняты — ошибка у поля «Отметьте хотя бы одно.» (srv.socks_accept_none):
    не нужен вход — его выключатель. Одна проверка — её же зовёт восстановление копии (часть 4в)."""
    if not isinstance(v, dict) or set(v) - set(protos.ACCEPT_KEYS):
        raise UserError(Msg("srv.bad_accept"))
    out = {k: check_flag(v[k]) if k in v else True for k in protos.ACCEPT_KEYS}
    if not any(out.values()):
        raise UserError(Msg("srv.socks_accept_none"))
    return out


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


def copy_settings(st: dict, proto: str, patch: dict) -> dict:
    """settings состояния st с полями протокола из patch поверх (без записи: для вопросов до сохранения)."""
    s = copy.deepcopy(st.get("settings") or {})
    if proto == "awg":
        s.update(patch)
    else:
        sec = s.get(proto) if isinstance(s.get(proto), dict) else {}
        s[proto] = {**sec, **patch}
    return s


DIAL_LOST_AFTER = 70     # с сверх RekeyAfterTime без рукопожатия — сервер не дозванивается (как «выход лёг» у стороны A)


def _dial_lost(live: dict | None, ep: str, limit: int) -> bool:
    """Сервер звонит клиенту сам (сторона B, часть 6б), в конфиге уже нужный адрес ep, а сервер звонит не туда и не дозванивается
    (рукопожатия нет дольше limit — RekeyAfterTime + 70, как «выход лёг» у стороны A): ядро само уводит адрес туда, откуда пришёл
    последний пакет клиента, и, пока прежний адрес клиента ещё отвечал, увело на него (стенд части 6в: имя сменилось, панель
    записала новый адрес, клиент ответил с прежнего, потом прежнего не стало — сервер звонил туда без конца, syncconf молчит: файл
    уже верный). Работающее не трогаем: пока рукопожатия идут, клиент на связи и с другого адреса. Живого нет (сервер не прочитан,
    клиент выключен) — не знаем, ничего."""
    return bool(live) and live.get("endpoint") != ep and time.time() - (live.get("handshake") or 0) > limit


class ServerManager:
    def __init__(self, engine):
        self.e = engine
        self._pub_cache: dict[str, str] = {}

    # --------------------------------------------------------------- чтение
    def _target(self, proto: str = "awg") -> system.Target:
        """Сервер протокола: AmneziaWG (в режиме контейнера с 1.27.0 — вход, а не маршрутизатор: Target.server),
        WireGuard (его вход, этап 2.2) или SOCKS5 (его вход или файлы, этап 2.4, часть 3б2 — _proto_server); нет — ошибка."""
        t = self.e.target
        if not t or not t.exists:
            raise UserError(Msg("srv.no_server"))
        if proto != "awg":
            w = self._proto_server(proto) or self._make_off(t, proto)
            if w is None:
                raise UserError(Msg(SERVER_DOWN[proto]))
            return w
        return self._alive(server_of(t))

    def _alive(self, s: system.Target) -> system.Target:
        """Сервер с нынешним процессом. Контейнер только что сделан заново (новый порт, подсеть, маскировка), перезапущен или
        остановлен (выключатель, восстановление копии), а цель прохода — ещё прежняя: её файлы читались через исчезнувший
        процесс, и до следующего прохода любое сохранение и действие с клиентом отвечало «Сервер не найден» (Ч2б2.16, Ч2а3.05).
        Работает — он же с новым процессом (system.target_again); выключен или остановлен командой Docker — его файлы, как у
        выключенного; иначе (упал, запускается, Docker молчит) — как есть."""
        if not isinstance(s, system.ContainerTarget) or not s.gone():
            return s
        try:
            now = system.target_again(s)
            if now is None and s.proto == "awg":
                on = self.e.awg_on(self.e.store.snapshot())
                if not on or system.awg_hand_stopped() == s.name:
                    now = system.awg_off_container(s.name, hand=on)
        except (system.SysError, OSError, http.client.HTTPException):
            return s
        return now or s

    def _proto_server(self, proto: str) -> system.Target | None:
        """Сервер протокола, кроме AmneziaWG, которому сейчас можно писать клиентов: WireGuard — работающий; SOCKS5 —
        работающий вход или, пока он включён (подсеть известна: t.socks_net), его файлы на диске (t.socks_files) — и когда
        контейнер перезапускается: пользователи — это файл панели, а программа прочтёт его при запуске (как список
        пользователей для правил, урок Ц1-02). Выключен — его файлы (_off); включён, а не работает WireGuard, или файлов
        нет — None."""
        t = self.e.target
        s = server_of(t, proto)
        if s is not None:
            return self._alive(s)
        if proto == "socks" and isinstance(getattr(t, "socks_net", None), str) and t.socks_net:
            f = getattr(t, "socks_files", None)
            return f if isinstance(f, system.Target) else None
        return self._off(t, proto)

    @staticmethod
    def _off(t, proto: str) -> system.Target | None:
        """Файлы выключенного WireGuard или SOCKS5 (Engine._off_server; этап 3.2, часть 4) — как AwgOff у AmneziaWG; включён — None."""
        f = off.get(proto) if isinstance(off := getattr(t, "off", None), dict) else None
        return f if isinstance(f, system.Target) else None

    def _make_off(self, t, proto: str) -> system.Target | None:
        """Клиента добавляют выключенному протоколу, у чьего сервера ещё нет файлов, — это SOCKS5 обновившихся с 1.26.0, которые его ни
        разу не включали («записи нет»): выключен теперь записью, и файлы делаются сразу, как у новой установки (Engine._off_files) —
        конфиг выдаётся и до включения."""
        if getattr(t, "kind", None) not in ("router", "host") or protos.is_on(self.e.store.snapshot(), proto):
            return None

        def off(s):
            protos.edit(s, proto)[protos.switch_key(proto)] = False
        self.e.store.mutate(off)
        self.e._off_files(proto, t, self.e.store.snapshot())
        self.e._off_server(proto, t)
        return self._off(t, proto)

    # ------------------------------------------- «Добавить клиента» и сервер, который ещё не работает (этап 3.2, часть 4)
    def _up(self, proto: str) -> bool:
        """Можно ли сейчас записать клиента серверу: работает — или выключен (клиент ляжет в файл). Включён, а интерфейса ещё нет, — нет."""
        t = self.e.target
        if config.DRY_RUN or not isinstance(t, system.Target) or not t.exists:
            return True                             # цели нет — скажет само добавление
        s = self._alive(server_of(t)) if proto == "awg" else self._proto_server(proto)
        on = self.e.store.peek(lambda st: protos.is_on(st, proto))
        if s is None or s.kind == "off":
            # включён, а цель прохода ещё «выключен» (режим хоста: службу проход только запускает) — клиент лёг бы в файл, который служба уже
            # прочитала, и сервер его не знал бы. Остановленный руками, упавший и пропавший — файлы: ждать некого
            return not on or s is not None and bool(s.hand or s.missing or s.down is not None)
        if s.kind == "files":
            return True
        try:
            return s.is_up()
        except (system.SysError, OSError, subprocess.TimeoutExpired):
            return False                            # контейнер как раз перезапускается

    def wait_up(self, ps, secs: float | None = None) -> None:
        """Сервер ещё поднимается (первые секунды после включения или перезапуска) — подождать его: раньше `awg syncconf` отказывал, всё
        возвращалось назад, а человек видел техническую строку. Не дождались — отказ словами. Звать без замка движка: сервер поднимает
        проход."""
        till = time.monotonic() + (UP_SECS if secs is None else secs)
        for p in ps:
            while not self._up(p):
                if time.monotonic() >= till:
                    raise UserError(Msg(SERVER_DOWN[p]))
                time.sleep(0.2)

    @contextlib.contextmanager
    def locked_up(self, ps):
        """Замок движка — в миг, когда серверы ps готовы принять клиента. Между «готов» и замком успевает целый проход, и сервер, который он
        видел ещё не запущенным, снова «не готов» (тестовый VPS: отказ через 4 с после включения WireGuard) — отпустить и ждать дальше, в
        тот же срок."""
        till = time.monotonic() + UP_SECS
        while True:
            self.wait_up(ps, max(0.0, till - time.monotonic()))
            self.e.lock.acquire()
            if all(self._up(p) for p in ps) or time.monotonic() >= till:
                break
            self.e.lock.release()
            time.sleep(0.2)
        try:
            yield
        finally:
            self.e.lock.release()

    def _switch(self, proto: str, on: bool) -> None:
        """Выключатель протокола — тот же, что на вкладке «Сервер»."""
        if proto == "awg":
            self.update_server({"awg_on": on})
        else:
            {"wg": self.update_wg, "socks": self.update_socks}[proto]({"on": on})

    def _why_down(self, proto: str, since: float) -> Msg | None:
        """Почему сервер не включился — словами события, которым об этом сказал проход. Занятый порт — нашими словами: Docker говорит
        об этом тремя строками с «HTTP 500» и «networking»."""
        for ev in reversed(self.e.events):
            if ev["t"] < since:
                break
            if ev["level"] == "error" and (m := ev["msg"]).key.startswith(f"ev.{proto}_"):
                port = BUSY_AT.search(str(m.p.get("error") or "")) if proto != "socks" else None
                return Msg(m.key, **{**m.p, "error": Msg("srv.port_busy", port=int(port[1]))}) if port else m
        s = server_of(self.e.target) if proto == "awg" and self.e.target else None
        return s.off_msg() if isinstance(s, system.AwgOff) and s.down is not None else None

    def _wait_on(self, proto: str, since: float) -> None:
        """Включённый протокол работает: так говорит проход (Engine.servers), интерфейс на месте, а порт прокси — у программы входа.
        Причина известна и не проходит FAIL_SECS — ждать до конца срока незачем."""
        till, bad = time.monotonic() + ON_SECS, None
        while not ((self.e.servers or {}).get(proto) == "on" and self._up(proto)
                   and (proto != "socks" or config.DRY_RUN or self.e.socks_open())):
            now, why = time.monotonic(), self._why_down(proto, since)
            bad = (bad or now) if why else None
            if now >= till or bad and now - bad >= FAIL_SECS:
                raise UserError(why or Msg(SERVER_DOWN[proto]))
            time.sleep(0.2)

    def with_on(self, ps, fn):
        """Включить выключенные протоколы ps и сделать fn() — одним делом: «Добавить клиента», «+ Добавить устройство» и другой протокол
        устройства с галочкой «Включить …». Сначала серверы, потом клиент: он появляется у работающего сервера тем же путём, что всегда, — и
        так же не ходит никуда раньше правил со своим адресом. Не включился — выключен снова, и fn не звали (клиента нет); отказал fn —
        выключается обратно то, что включили здесь: порт без клиента открытым не остаётся. Звать без замка движка."""
        turned = []
        try:
            for p in ps:
                if not protos.is_on(self.e.store.snapshot(), p):
                    since = time.time()
                    turned.append(p)
                    self._switch(p, True)
                    self._wait_on(p, since)
            return fn()
        except Exception:
            for p in reversed(turned):
                try:
                    self._switch(p, False)
                except Exception as e:  # noqa: BLE001 — не выключился: об этом скажет проход (ev.*_off_failed)
                    log.warning("%s is not switched back off: %s", protos.TITLE[p], e)
            raise

    def _servers(self) -> list[system.Target]:
        """Серверы всех протоколов, где сейчас записаны клиенты, — в порядке protos.PROTOS (AmneziaWG — первым)."""
        out = [self._target()]
        for p in protos.PROTOS:
            if p != "awg":
                s = self._proto_server(p)
                if s is not None:
                    out.append(s)
        return out

    def _owner(self, pk: str) -> system.Target:
        """Сервер, на котором записан клиент: протокол клиента — это сервер, где он есть (С14). Нигде нет — AmneziaWG
        (дальше — «не найден», как раньше). Сервер другого протокола, который не читается, поиску не мешает."""
        servers = self._servers()
        if len(servers) == 1:
            return servers[0]                   # других серверов нет — читать незачем
        try:
            if self.load(servers[0], names=False)[0].peer(pk) is not None:
                return servers[0]
        except UserError:
            pass
        for s in servers[1:]:
            try:
                if self.load(s, names=False)[0].peer(pk) is not None:
                    return s
            except UserError:
                continue
        return servers[0]

    def load(self, t: system.Target, names: bool = True) -> tuple[ServerConf, list[dict]]:
        """names=False — без clientsTable (личные настройки клиентов, когда имена прочитать не удалось, Л10.07)."""
        t = server_of(t)
        text = t.read_file(t.conf_path)
        if text is None:
            if isinstance(t, system.AwgOff) and t.missing:
                return ServerConf(), []         # сервера нет — и клиентов нет: WireGuard и SOCKS5 работают без него (Ч2а2.01)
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

    def client_host(self, st: dict, pk: str | None = None, proto: str = "awg") -> str:
        """Адрес сервера в конфигах клиентов протокола: свой у клиента (pk) — если он среди адресов его протокола, иначе
        выбранный у протокола (С10: свой входящий адрес у каждого) или внешний адрес. Отдельно от public_host — тот же
        адрес у панели и её сертификата."""
        own = self.own_host(st, pk, proto) if pk else None
        # не записан (до первого запуска с 1.27.0 — split_hosts) — как у AmneziaWG: тот же сервер
        return own or protos.get(st, proto, "client_host") or \
            (st["settings"].get("client_host") if proto != "awg" else None) or self.public_host(st)

    def own_host(self, st: dict, pk: str, proto: str = "awg") -> str | None:
        """Свой адрес сервера у клиента, который действует: он есть среди адресов его протокола — одна проверка у всех
        (Ч5.01: у AmneziaWG её не было, и адрес, убранный на «Сервере», оставался в конфигах, пока он есть у WireGuard, — а туда
        его скопировало обновление). Нет — None: «как у всех»."""
        own = (st.get("chost") or {}).get(pk)
        return own if own and own in self.host_choices(st, proto) else None

    def client_port(self, st: dict, pk: str | None, proto: str, port: int) -> int:
        """Порт сервера в конфиге клиента (этап 4): свой порт адреса, который клиенту выбран («Адреса сервера»), иначе порт сервера (port). У
        клиента без выбранного адреса — порт сервера, даже когда его адрес — тот же самый IP: дополнительным адресом бывает и основной, со
        своим портом. Одно место на конфиг, QR-код, vpn://, личную страницу и бота — как client_host."""
        own = self.own_host(st, pk, proto) if pk else None
        return own and own in inaddr.listed(st, proto) and inaddr.port(st, own, proto) or port

    def in_ports(self, st: dict, host: str, ports, relay) -> dict:
        """Свои порты дополнительного входящего адреса и «Это другой сервер (пересылка)» из окна адреса («Маршрутизация» → «Адреса сервера»;
        этап 4, Р31–Р33) → проверенная запись inaddr.KEY. Порт — у протоколов, у которых этот адрес в списке; пусто или порт сервера — своего
        нет. На этом сервере порт не может быть портом другого протокола (и выключенного), обратного выхода и прокси SOCKS5: правило забрало бы
        его у них; занятость — по UDP и по адресу: программа на 0.0.0.0 — занят, на другом адресе — нет (С38). Порты двух протоколов у одного
        адреса разные — и у пересылки: чей пакет, по порту и видно."""
        from . import checks, wginput
        old, out = inaddr.rec(st, host), {}
        mine = [p for p in protos.CONFIGS if host in inaddr.listed(st, p)]
        if not isinstance(ports, dict) or set(ports) - set(protos.CONFIGS):
            checks.bad("err.bad_value")
        with checks.field("relay"):
            away = checks.flag(relay)
            if away and not inaddr.relay(st, host) and (host in [self.client_host(st, None, p) for p in protos.PROTOS] or self._addr_here(host)):
                # он и так на этом сервере: окно галочки не показывает. Уже отмеченный остаётся: «Входящим адресом сервера» выбирают и пересыльщика
                checks.bad("err.bad_value")
        srv = {p: self.server_port(p) for p in protos.CONFIGS}
        for p in mine:
            v = ports.get(p)
            if v in (None, "") or isinstance(v, str) and not v.strip():
                continue
            with checks.field(f"ports.{p}"):
                if (n := wginput.port_number(v)) is None:
                    checks.bad("srv.bad_port")
                if n == srv[p]:
                    continue
                if not away and (n != old.get(p) or inaddr.relay(st, host)) and (err := self._in_port_problem(st, host, p, n)):
                    checks.bad(err)
            out[p] = n
        at = {p: out.get(p) or srv[p] for p in mine}
        for p in reversed(mine):
            hit = next((q for q in mine if q != p and at[p] and at[q] == at[p]), None)
            if hit and p in out:                            # ошибка — у поля, где порт вписан
                checks.bad(Msg("ra.port_twice", port=at[p], proto=protos.TITLE[hit]), field=f"ports.{p}")
        if away:
            out[inaddr.RELAY] = True
        return out

    def _addr_here(self, host: str) -> bool:
        """Стоит ли адрес на этом сервере сам — не панель его поставила (Engine.addr_here)."""
        f = getattr(self.e, "addr_here", None)
        return bool(f(host)) if callable(f) else False

    def _in_port_problem(self, st: dict, host: str, proto: str, port: int) -> Msg | None:
        """Можно ли вести этот порт адреса host на сервер протокола. host не на этом сервере (домен, внешний адрес облака) — правило встанет на
        все его адреса, и проверка — по всем."""
        from . import socksbox, wginput
        if inaddr.family(host) == 6:
            return Msg("srv.dns_v6", value=host)                # IPv6 для своего порта — 1.28.0
        on = getattr(self.e, "addrs_on", lambda: {})()          # адреса, которые стоят на сервере
        at = host if host in on else None
        others = {n for p in protos.CONFIGS if p != proto and (n := self.server_port(p))} | {self._socks_port()} | set(wginput.EXIT_PORTS)
        if proto != "awg":
            others |= set(system.awg_held_ports())
        if port in others:
            return Msg("srv.port_busy", port=port)
        # тот же порт у другого протокола: у этого же адреса — ниже (in_ports), у другого — только когда правило одного из них на все адреса
        hit = next((p for h, n, p in inaddr.own_ports(st) if n == port and p != proto and h != host and (at is None or h not in on)), None)
        if hit:
            return Msg("ra.port_twice", port=port, proto=protos.TITLE[hit])
        if wginput.udp_taken_at(port, at, getattr(self.e, "vpn_addrs", lambda: ())()) and not socksbox.give_way(port):
            return Msg("srv.port_busy", port=port)
        return None

    def server_port(self, proto: str, srv: system.Target | None = None) -> int | None:
        """Порт сервера VPN протокола — и выключенного (с диска); None — не прочитался или сервера нет. Зовёт и проход: читается одна строка, а не
        весь конфиг с клиентами. srv — цель этого прохода (вне прохода — нынешняя: _alive)."""
        from . import wginput
        try:
            if proto == "awg":
                t = srv or self._alive(server_of(self.e.target))
                text = t.read_file(t.conf_path)
            else:
                text = wginput.conf_text() if getattr(self.e.target, "kind", None) in ("router", "host") else None
        except Exception:  # noqa: BLE001
            return None
        m = _LISTEN.search(text or "")
        return wginput.port_number(m.group(1)) if m else None

    def host_choices(self, st: dict, proto: str = "awg") -> list[str]:
        """Адреса, из которых клиенту протокола выбирают свой (#37): основной, выбранный для всех и дополнительные с
        вкладки «Сервер» (у каждого протокола свои, С10). Меняется только адрес, к которому подключается клиент, — не адрес
        выхода в интернет."""
        sec = protos.section(st, proto)
        out = []
        for h in (self.public_host(st), sec.get("client_host"), *(sec.get("extra_hosts") or [])):
            if h and h not in out:
                out.append(h)
        return out

    def all_host_choices(self, st: dict) -> list[str]:
        """Входящие адреса всех протоколов: свой адрес клиента (chost) хранится, пока он есть хоть у одного (протокол
        клиента знает его сервер, а не состояние; какой из них в конфиге — решает client_host по протоколу)."""
        out = []
        for p in protos.PROTOS:
            for h in self.host_choices(st, p):
                if h not in out:
                    out.append(h)
        return out

    def host_addrs(self, port: int) -> dict:
        """Найденные адреса сервера для выбора на вкладке «Сервер»."""
        if config.DRY_RUN:
            return {"v4": self.e.public_v4 or "203.0.113.10", "v6": ["2001:db8:42::10"], "v6_listen": True}
        return {"v4": self.e.public_v4, "v6": hostnet.global_ipv6(),
                "v6_listen": hostnet.udp6_listening(port)}

    def _dns_live(self, proto: str = "awg") -> str | None:
        """Адрес DNS на сервере для конфигов клиентов протокола (None — программа не работает): в режиме хоста — адрес его
        сервера, на котором слушает программа (этап 2.3, часть 1в), в режиме контейнера — адрес его сервера в VPN (страж
        входа ведёт порт 53 к программе в маршрутизаторе). Программа одна на все протоколы (этап 2.4, часть 2б)."""
        f = getattr(self.e, "dns_addr", None)
        if callable(f):
            return f(proto)
        d = getattr(self.e, "dns_state", None) or {}       # подделки тестов без DnsMixin
        return d.get("listen") if d.get("state") == "on" else None

    def _dns_view(self, watch: bool = False) -> dict | None:
        """Программа DNS на сервере для «Сервера» (одна на все протоколы; подделки тестов без DnsMixin — нет). watch — вкладка
        открыта: время ответа — у каждого сервера (Engine.dns_view)."""
        f = getattr(self.e, "dns_view", None)
        return f(watch=watch) if callable(f) else None

    def profile(self, st: dict, sc: ServerConf, pk: str | None = None, proto: str = "awg") -> awgserver.ClientProfile:
        s = st["settings"]
        params = sc.params()
        if proto != "awg":
            # клиент обычного WireGuard: свои адрес, MTU (1420) и keepalive (одно число, 25) — С10, Р5. DNS — общий (один на
            # все протоколы, этап 2.4, часть 2б): серверы DNS и «DNS на сервере» — settings
            sec = protos.section(st, proto)
            # DNS на сервере в конфиге — адрес сервера своего протокола (часть 1в: в режиме хоста — awgw0, а не awg0;
            # прежние конфиги с адресом awg0 работают перехватом): sc — конфиг его сервера
            return awgserver.ClientProfile(host=self.client_host(st, pk, proto) or "SERVER_IP", port=self.client_port(st, pk, proto, sc.port),
                                           server_pub=self.server_pub(sc),
                                           dns=profile_dns(s, sc, self._dns_live(proto)),
                                           mtu=int(sec.get("client_mtu") or protos.DEFAULT_MTU[proto]),
                                           keepalive=sec.get("client_keepalive") or protos.DEFAULT_KEEPALIVE[proto])
        return awgserver.ClientProfile(
            host=self.client_host(st, pk) or "SERVER_IP",
            port=self.client_port(st, pk, "awg", sc.port),
            server_pub=self.server_pub(sc),
            dns=profile_dns(s, sc, self._dns_live()),
            mtu=int(s.get("client_mtu") or DEFAULT_MTU),
            keepalive=s.get("client_keepalive") or awgserver.default_keepalive(params),
        )

    def list_clients(self, t: system.Target, names: bool = True, live: bool = True) -> list[dict]:
        """Клиенты для движка и интерфейса: конфиг + clientsTable + живые данные. names=False — без clientsTable.
        Клиенты обоих серверов (этап 2.2): proto — сервер, где клиент записан; клиенты WireGuard — после AmneziaWG, и
        их сервер, который не читается, не мешает списку AmneziaWG. Клиенты WireGuard — из файлов его сервера на диске
        (t.wg_files), пока подсеть известна (t.wg_net): при любом состоянии контейнера или службы — перезапуск, запуск
        панелью, Docker не ответил; живые данные — только у работающего (server_of(t, "wg")). Иначе в такой проход
        правила стояли с его подсетью, но без личных «Блокировать» и выходов его клиентов (проверка Ц, Ц1-02, Ц2-01).
        Файлов нет (подделки тестов) — как раньше, у работающего. live=False — без живых данных совсем: сервер ещё не
        поднят (правила «до панели» переноса на хост, movehost.write_hold; часть 6в2: иначе «awg show … No such device» в
        строке установщика)."""
        a = server_of(t)
        self.read_all, self._live_keys = True, {}
        # выключенный AmneziaWG (этап 2.3, часть 1б): его клиенты — с диска (конфиги, сроки, лимиты на месте), живых данных нет
        out = self._list_one(a, names, "awg", live_from=None if not live or isinstance(a, system.AwgOff) else False)
        w = server_of(t, "wg")
        files = getattr(t, "wg_files", None) if isinstance(getattr(t, "wg_net", None), str) else None
        src = files if isinstance(files, system.Target) else w
        if src is not None:
            try:
                out += self._list_one(src, names, "wg", live_from=w if live else None)
            except Exception as e:  # noqa: BLE001
                self.read_all = False
                log.warning("WireGuard clients: %s", e)
        # пользователи SOCKS5 (этап 2.4, часть 3б) — тем же путём: из файла входа на диске, пока его подсеть известна
        # (t.socks_net: вход включён), при любом состоянии контейнера; вместо рукопожатий — когда был подключён (_socks_live)
        sf = getattr(t, "socks_files", None) if isinstance(getattr(t, "socks_net", None), str) else None
        if isinstance(sf, system.Target):
            try:
                out += self._list_one(sf, names, "socks", live_from=self._socks_live() if live else None)
            except Exception as e:  # noqa: BLE001
                self.read_all = False
                log.warning("SOCKS5 users: %s", e)
        # выключенные WireGuard и SOCKS5 — из их файлов, с отметкой srv_off (правилам их не показывать: Engine.led; этап 3.2, часть 4)
        for p in protos.PROTOS:
            if (off := self._off(t, p)) is not None:
                try:
                    out += [{**c, "srv_off": True} for c in self._list_one(off, names, p, live_from=None)]
                except Exception as e:  # noqa: BLE001
                    self.read_all = False
                    log.warning("%s (off) clients: %s", protos.TITLE[p], e)
        return out

    def _socks_live(self) -> dict[str, dict]:
        """Живые данные пользователей SOCKS5 — в том же поле, что у VPN, но без счётчиков (rx, tx): их трафик — из таблиц учёта."""
        seen = getattr(self.e, "socks_seen", None)
        return {pk: {"handshake": t} for pk, t in seen.items()} if isinstance(seen, dict) else {}

    def _list_one(self, srv: system.Target, names: bool, proto: str, live_from=False) -> list[dict]:
        """live_from — чей dump брать (False — самого srv; None — ничей: сервер не работает, живых данных нет) или готовые живые данные."""
        from . import socksbox
        sc, rows = self.load(srv, names)
        names = {r["clientId"]: r.get("userData") or {} for r in rows}
        src = srv if live_from is False else live_from
        try:
            live = src if isinstance(src, dict) else src.dump() if src is not None else {}
            if proto in protos.CONFIGS and isinstance(src, system.Target):
                self._live_keys[proto] = set(live)      # кого сервер пускает на самом деле (sync_live, Ю1.11)
        except Exception as e:  # noqa: BLE001
            log.warning("%s", e)
            live = {}
        # только у кого есть конфиг и чьи это устройства: без копии всего
        keys, whose = self.e.store.peek(lambda s: (set(s.get("keys") or {}), {
            pk: (d["of"], groups.title(s, d["of"]), d.get("name") or "") for pk, d in (s.get("devices") or {}).items()}))
        out = []
        for p in sc.peers:
            ud = names.get(p.public_key, {})
            out.append({
                "public_key": p.public_key, "ip": p.ip, "enabled": p.enabled, **({"nets": nets} if (nets := p.nets) else {}),
                "name": ud.get("clientName") or "", "created": ud.get("creationDate") or "",
                "live": live.get(p.public_key) if p.enabled else None,
                # есть ли что выдать: у VPN — закрытый ключ, у пользователя SOCKS5 — логин и пароль (этап 3.2, часть 5)
                "has_config": all(socksbox.login_of(p)) if proto == "socks" else p.public_key in keys, "proto": proto,
                # клиент из нескольких устройств (groups.py): номер клиента и имя устройства
                **({"client": whose[p.public_key][0], "client_name": whose[p.public_key][1],
                    # имён из файла нет (names=False, файл не прочитался) — из записи панели
                    "device": groups.dev_name(whose[p.public_key][1], ud.get("clientName") or "") or whose[p.public_key][2]}
                   if p.public_key in whose else {}),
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
        self.keep_notes(t, old_conf)
        if getattr(t, "base_kind", t.kind) == "host" and awgserver.drop_save_config(sc):
            self.e.event("warn", Msg("ev.saveconfig_off"))
        if rows is None:
            t.write_file(t.conf_path, sc.render())
        else:       # оба файла или ни одного: мало места — и в списке, и у сервера всё прежнее (Ч3б.02)
            t.write_files([(t.conf_path, sc.render(), 0o600),
                           (t.clients_table_path, awgserver.render_clients_table(rows), 0o644)])
        if port:
            try:
                t.change_port(port[0], port[1], old_conf)
            except system.SysError as e:
                if t.kind != "container":           # контейнер сам вернул прежний конфиг вместе с собой
                    self._put_back(t, old_conf, None)
                    t.restart()
                if getattr(e.msg, "key", None) in ("srv.port_mark", "sys.gate_failed"):     # отметку не записать (Л0.01), порт не закрыть — смены не было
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
                if getattr(getattr(e, "msg", None), "key", None) == "sys.gate_failed":
                    self._put_back(t, old_conf, old_rows)       # контейнер не трогали: работает на прежних настройках — и файлы прежние (Я1б.12)
                    raise UserError(e.msg) from None
                log.warning("restart with the new settings: %s", e)
                up = False
            if old_conf is not None and not up:
                # новые настройки сервер не принял (значение, которое AmneziaWG не берёт, Л4.08): прежние обратно, как у
                # смены порта, — иначе VPN не работал ни у кого, а панель перезапускала сервер по кругу
                log.warning("the AWG server did not come up with the new settings: the previous config is back")
                self._put_back(self._after_restart(t), old_conf, old_rows)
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
                self._put_back(self._after_restart(t), old_conf, old_rows)
                raise
            self._relist(t)
        self.e.trigger()

    def keep_notes(self, t: system.Target, conf: str | None) -> None:
        """Перед тем как переписать файл сервера: сервер поставлен не панелью, и кто есть кто человек подписал прямо в нём, а панель пишет
        файл заново без подписей — копия рядом (Я6а.13)."""
        if awgserver.has_notes(conf):
            self.e.event("warn", Msg("ev.conf_notes_kept", file=t.keep_copy(t.conf_path)))

    def _relist(self, t: system.Target | None = None) -> None:
        """Список движка — сразу по новой записи, не дожидаясь прохода: чьё это устройство теперь (Ю1.05)."""
        try:
            self.e.clients = self.list_clients(self.e.target or t)     # клиенты обоих серверов
        except Exception:  # noqa: BLE001
            pass

    def _after_restart(self, t: system.Target) -> system.Target:
        """Файлы сервера, который только что перезапускали: у контейнера уже другой процесс, и прежний путь к ним никуда не ведёт —
        «вернула прежние настройки» было неправдой, а сервер лежал с негодными (Я6а.04). Контейнер упал целиком — процесса нет
        вовсе: через Docker, как у выключенного."""
        now = self._alive(t)
        if isinstance(now, system.ContainerTarget) and now.proto == "awg" and now.gone():
            try:
                return system.awg_off_container(now.name)
            except (system.SysError, OSError, http.client.HTTPException) as e:
                log.warning("the files of %s: %s", now.name, e)
        return now

    @staticmethod
    def _put_back(t: system.Target, conf: str | None, rows: str | None) -> None:
        try:
            if conf is not None and rows is not None:
                t.write_files([(t.conf_path, conf, 0o600), (t.clients_table_path, rows, 0o644)])
            elif conf is not None:
                t.write_file(t.conf_path, conf)
            elif rows is not None:
                t.write_file(t.clients_table_path, rows, 0o644)
        except OSError as e:
            log.warning("could not put the server config back: %s", e)

    # ---------------------------------------------------------------- клиенты
    def add_client(self, name: str, proto: str = "awg", login: str | None = None, password: str | None = None) -> str:
        """Новый клиент с одним устройством. proto — его сервер: "awg", "wg" (обычный WireGuard, этап 2.2) или "socks" — пользователь
        входа SOCKS5 (login и password — свои, С28: проверены checks.socks_login / socks_password; нет — случайные)."""
        return self.add_devices([{"name": name, "proto": proto, "login": login, "password": password}])[0]

    def add_devices(self, devs: list[dict], title: str | None = None, to: str | None = None, swap: bool = False) -> list[str]:
        """Новый клиент с устройствами devs ([{"name", "proto", "login"?, "password"?}]; одно — клиент как всегда, title — имя
        клиента) или новые устройства клиента to (его номер или ключ; этап 3.2, часть 3а). Все или ни одного: каждый сервер — одной
        записью, не записался второй — у первого всё назад. → ключи.

        VPN — закрытый ключ в `keys`; пользователь SOCKS5 (этап 2.4, часть 3б2; Р28) — логин 8 и пароль 20 случайных знаков, номер —
        видом ключа клиента VPN, `keys` не пишется (вместо конфига VPN — ссылка, логин и пароль: _socks_config). Личная ссылка — сразу у каждого нового клиента (1.22.0), одна на клиента.

        **Новое устройство клиента со своим выходом или правилами создаётся отключённым** (wait): сервер узнаёт его раньше, чем встанут
        правила с его адресом, и эти доли секунды оно шло бы по «По умолчанию» протокола — мимо выхода клиента, и с «Блокировать».
        Включает его sync_devices — в том же проходе, сразу после правил, и только он: «Включить» ждущих не трогает (Ю1.01).

        swap — устройство встаёт вместо другого (change_proto): места ему хватает и у клиента с DEVICES_MAX, «создан» в журнале нет."""
        for d in devs:
            d["name"] = (d["name"] or "").strip()[:NAME_MAX]
            if not d["name"]:
                raise UserError(Msg("err.name_required"))
            if d["proto"] not in protos.PROTOS:
                raise UserError(Msg("err.bad_value"))
        from . import socksbox
        # из change_proto — уже под замком, он дождался сам
        with self.e.lock if swap else self.locked_up(list(dict.fromkeys(d["proto"] for d in devs))):
            st = self.e.store.snapshot()
            was = {c["public_key"]: c for c in getattr(self.e, "clients", None) or ()}
            mine = groups.members(st, groups.of(st, to)) if to else []
            if to:
                if not any(pk in was for pk in mine):
                    raise UserError(Msg("err.not_found"))
                if len(groups.alive(st, mine)) + len(devs) - swap > groups.DEVICES_MAX:
                    raise UserError(Msg("err.bad_value"))
                title = self.title_of(st, to)
            many = bool(to) or len(devs) > 1
            title = title or devs[0]["name"]
            on = not to or (groups.client_on(st, groups.of(st, to)) if groups.is_cid(groups.of(st, to)) else was[mine[0]]["enabled"])
            cp = groups.rec(st, to) if to else {}
            # и у отключённого клиента: «Включить» до конца прохода пустило бы его раньше правил (Ю1.01)
            hold = (cp.get("outbound") or "inherit") != "inherit" or cp.get("rules_mode") == "custom"
            plan: dict[str, tuple] = {}
            made = []                       # (устройство, протокол, ключ, закрытый ключ, адрес)
            for d in devs:
                p = d["proto"]
                if p not in plan:
                    t = self._target(p)
                    if isinstance(t, system.AwgOff) and t.missing and not t.exists:
                        raise UserError(t.off_msg())
                    plan[p] = (t, *self.load(t))
                t, sc, rows = plan[p]
                priv = None
                if p == "socks":
                    if sc.network is None:
                        raise UserError(Msg("srv.no_socks"))
                    if d.get("login") and d["login"] in socksbox.logins(sc):
                        raise UserError(Msg("err.socks_login_taken", login=d["login"]))     # у двух клиентов один логин — нельзя (Р28)
                    pk = socksbox.add_user(sc, d.get("login"), d.get("password"))[0]
                else:
                    priv, pk = system.genkey() if not config.DRY_RUN else _demo_keypair()
                    sc.peers.append(awgserver.Peer(pk, t.psk_for_new_client(), f"{sc.next_ip()}/32"))
                peer = sc.peer(pk)
                peer.enabled = on and not hold
                rows.append({"clientId": pk, "userData": {
                    "clientName": groups.label(title, d["name"]) if many else d["name"], "creationDate": awgserver.amnezia_date()}})
                made.append((d, p, pk, priv, peer.ip))

            def keep(st):
                now = time.time()
                for _, _, pk, priv, _ in made:
                    if priv:
                        st.setdefault("keys", {})[pk] = priv
                    # сообщить, когда подключится впервые (limits.first_seen); сменили протокол — клиент тот же: только если ещё ни разу (Я6б.10)
                    if not swap or to in st.get("await_first", {}):
                        st.setdefault("await_first", {})[pk] = now
                cid, rest = made[0][2], made[1:]
                if to:
                    cid, rest = groups.of(st, to), made
                    if not groups.is_cid(cid):
                        cid = groups.make(st, cid, title)
                        if not on:
                            st["groups"][cid]["off"] = True
                elif many:
                    cid = groups.make(st, cid, title, made[0][0]["name"])
                for d, _, pk, _, _ in rest:
                    groups.add(st, cid, pk, d["name"], wait=hold)
                if not to:
                    st.setdefault("shares", {})[secrets.token_urlsafe(18)] = {"pk": cid, "created": now}

            def undo(st):
                pks = [m[2] for m in made]
                cid = groups.of(st, pks[0])
                for pk in pks:
                    st.get("keys", {}).pop(pk, None)
                    st.get("await_first", {}).pop(pk, None)
                    (st.get("devices") or {}).pop(pk, None)
                    groups.drop_shares(st, pk)
                if groups.is_cid(cid):
                    groups.settle(st, cid)
            self.e.store.mutate(keep)
            done = []
            try:
                for t, sc, rows in plan.values():
                    self._write(t, sc, rows)
                    done.append((t, sc, rows))
            except Exception:
                new = {m[2] for m in made}
                for t, sc, rows in done:
                    sc.peers = [x for x in sc.peers if x.public_key not in new]
                    try:
                        self._write(t, sc, [r for r in rows if r["clientId"] not in new])
                    except Exception as e:  # noqa: BLE001 — и назад не вышло: устройство без записи — обычный клиент, его видно в списке
                        log.warning("new devices are not taken back: %s", e)
                self.e.store.mutate(undo)
                raise
            if not swap:
                self.e.event("info", Msg("ev.user_added", name=groups.label(title, devs[0]["name"]) if to else title if many else devs[0]["name"],
                                         ip=", ".join(m[4] for m in made)))
            return [m[2] for m in made]

    def title_of(self, st: dict, who: str) -> str:
        """Имя клиента (номер или ключ): у клиента из устройств — его, у остальных — имя из файла сервера."""
        cid = groups.of(st, who)
        if groups.is_cid(cid):
            return groups.title(st, cid)
        c = next((c for c in getattr(self.e, "clients", None) or () if c["public_key"] == cid), None) or {}
        return c.get("name") or c.get("ip") or cid[:8]

    def socks_password(self, pk: str, password: str | None = None) -> dict:
        """«Новый пароль» пользователя SOCKS5 (этап 2.4, часть 3б2; кнопка в окне клиента — этап 3.2): новый пароль в файле
        панели и сразу программе — обрываются соединения только его. password — свой (С28, проверен checks.socks_password),
        нет — случайный. → {"login", "password"}."""
        from . import socksbox
        with self.e.lock:
            t = self._owner(pk)
            sc, rows = self.load(t)
            p = sc.peer(pk)
            if p is None:
                raise UserError(Msg("err.not_found"))
            if getattr(t, "proto", "awg") != "socks":
                raise UserError(Msg("err.bad_value"))
            pw = socksbox.set_password(sc, pk, password)
            self._write(t, sc)
            self.e.event("info", Msg("ev.socks_password", name=self._name(rows, pk)))
            return {"login": socksbox.login_of(p)[0], "password": pw}

    def socks_login(self, pk: str, login: str, password: str | None = None) -> dict:
        """Свой логин пользователя SOCKS5 (С28, Р28 — окно устройства, этап 3.2, часть 6) и, если дан, свой пароль — одной записью: оба
        проверены checks.socks_login и socks_password; логин у двух пользователей одинаковым быть не может. Программа прежних больше не
        знает — соединения только его обрываются (reload). → {"login", "password"}."""
        from . import socksbox
        with self.e.lock:
            t = self._owner(pk)
            sc, rows = self.load(t)
            p = sc.peer(pk)
            if p is None:
                raise UserError(Msg("err.not_found"))
            if getattr(t, "proto", "awg") != "socks":
                raise UserError(Msg("err.bad_value"))
            cur, pw = socksbox.login_of(p)
            told = []
            if login != cur:
                if login in socksbox.logins(sc):
                    raise UserError(Msg("err.socks_login_taken", login=login))
                socksbox.set_login(sc, pk, login)
                told.append(Msg("ev.socks_login", name=self._name(rows, pk), login=login))
            if password not in (None, pw):
                pw = socksbox.set_password(sc, pk, password)
                told.append(Msg("ev.socks_password", name=self._name(rows, pk)))
            if told:
                self._write(t, sc)
                for m in told:                          # после записи: о несостоявшемся журнал не сообщает
                    self.e.event("info", m)
            return {"login": login, "password": pw}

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
        добавить клиента было нельзя. → кто теперь в нужном состоянии (уже был — тоже). Номер клиента из устройств — все его
        устройства, кроме отключённых отдельно (отдельно отключены все — включаются все, иначе кнопка ничего бы не делала).
        Ждущее правил (wait) не включается: его включит проход (Ю1.01).

        Серверы — каждый сам по себе (Ю1.08): отказал один — на остальных всё равно сделано, клиент отключён (включён) целиком, а его
        устройства на отказавшем догоняет проход (отметка late, sync_devices) — не «отключены отдельно». Отказ — исключением после
        всего остального; у него .done — кто в нужном состоянии (limits._Batch)."""
        if not wanted:
            return set()
        with self.e.lock:
            done = set()
            st = self.e.store.snapshot() if any(map(groups.is_cid, wanted)) else {}
            flat = {pk: on for pk, on in wanted.items() if not groups.is_cid(pk)}
            whole = {}                          # клиент из устройств → его ключи, которых это касается
            for cid, on in wanted.items():
                if groups.is_cid(cid):
                    pks = groups.members(st, cid)
                    whole[cid] = [pk for pk in pks if not on or not st["devices"][pk].get("off")] or pks
                    wait = {pk for pk in whole[cid] if on and st["devices"][pk].get("wait")}
                    done |= wait
                    flat.update(dict.fromkeys([pk for pk in whole[cid] if pk not in wait], on))
            # у каждого сервера — одна запись своих файлов и один syncconf (клиенты WireGuard — этап 2.2, пользователи
            # SOCKS5 — этап 2.4, часть 3б2: сроки и лимиты выключают их так же, обрыв — reload программы)
            told, failed = set(), None
            for t in self._servers():
                try:
                    sc, rows = self.load(t)
                    here = {p.public_key: p for p in sc.peers if p.public_key in flat}
                    switched = [p for pk, p in here.items() if p.enabled != bool(flat[pk])]
                    for p in switched:
                        p.enabled = bool(flat[p.public_key])
                    if switched:
                        self._write(t, sc, rows)
                except Exception as e:  # noqa: BLE001 — отказ одного сервера остальных не держит
                    failed = failed or e
                    continue
                done |= here.keys()
                for p in switched:     # после записи: о несостоявшемся отключении журнал и Telegram не сообщают
                    cid = groups.of(st, p.public_key)
                    if cid in told:
                        continue                # о клиенте из устройств — один раз
                    told.add(cid)
                    self.e.event("info", Msg("ev.user_enabled" if p.enabled else "ev.user_disabled",
                                             name=groups.title(st, cid) or self._name(rows, p.public_key)))
            # кого отказ и правда коснулся: сервер, который не прочитался, чужим клиентам не мешает
            lost = set(flat) - done - {pk for pk, d in (st.get("devices") or {}).items() if d.get("gone")} if failed else set()
            hit = {cid: pks for cid, pks in whole.items() if done & set(pks)}
            if hit:
                def mark(s):
                    for cid, pks in hit.items():
                        if cid not in (s.get("groups") or {}):
                            continue
                        s["groups"][cid].pop("off", None)
                        if not wanted[cid]:
                            s["groups"][cid]["off"] = True
                        for pk in pks:
                            d = s["devices"][pk]
                            if wanted[cid]:
                                d.pop("off", None)
                            d.pop("late", None)
                            if pk in lost:
                                d["late"] = True
                self.e.store.mutate(mark)
                self.e.trigger()
            done |= set(hit)
            if lost:
                failed.done = done
                raise failed
            return done

    def set_device(self, pk: str, on: bool) -> None:
        """Включить или отключить одно устройство клиента (отдельно): отключённое так остаётся отключённым и при «Включить клиента».
        Включили устройство отключённого целиком клиента — клиент включён, остальные его устройства теперь отключены отдельно. Ждущее
        правил здесь не включается (Ю1.01): только отметка, включит проход."""
        with self.e.lock:
            d = (self.e.store.snapshot().get("devices") or {}).get(pk)
            if d is None:                       # его только что отделили в другой вкладке: теперь это отдельный клиент (Ю1.05)
                return self.update_client(pk, enabled=on)
            if not (on and d.get("wait")):
                self.update_client(pk, enabled=on)

            def mark(st):
                cid = groups.of(st, pk)
                for k in ("off", "late"):
                    st["devices"][pk].pop(k, None)
                if not on:
                    st["devices"][pk]["off"] = True
                elif st["groups"][cid].pop("off", None):
                    for x in groups.members(st, cid):
                        if x != pk:
                            st["devices"][x]["off"] = True
            self.e.store.mutate(mark)
            self.e.trigger()

    def rename(self, who: str, name: str) -> None:
        """Новое имя клиента (номер клиента из устройств — и у файлов всех его устройств: «Пётр · Телефон») или устройства."""
        name = (name or "").strip()[:NAME_MAX]
        if not name:
            raise UserError(Msg("err.name_required"))
        with self.e.lock:
            st = self.e.store.snapshot()
            cid = groups.of(st, who)
            if not groups.is_cid(cid):
                return self.update_client(who, name=name)
            if cid not in (st.get("groups") or {}):        # удалили, или у него осталось одно устройство: окно старое
                raise UserError(Msg("err.client_gone"))
            old, mine = groups.title(st, cid), set(groups.members(st, cid))
            devs = {c["public_key"]: c["device"] for c in self.e.clients if c.get("client") == cid and c["public_key"] in mine}
            if who != cid:
                if who not in devs:
                    raise UserError(Msg("err.not_found"))
                devs, title = {who: name}, old
            else:                               # устройство с именем клиента (первое, созданное само) — и дальше с его именем
                devs, title = {pk: name if d == old else d for pk, d in devs.items()}, name
            self._rename_files({pk: groups.label(title, d) for pk, d in devs.items()})

            def keep(st):
                st["groups"][cid]["name"] = title
                if cid in st["clients"]:
                    st["clients"][cid]["name"] = title
                for pk, d in devs.items():
                    st["devices"][pk]["name"] = d
            self.e.store.mutate(keep)

    def _rename_files(self, names: dict[str, str]) -> None:
        """Имена в файлах серверов: {ключ: имя целиком}."""
        for t in self._servers():
            try:
                sc, rows = self.load(t)
            except UserError:
                continue
            hit = [pk for pk in names if sc.peer(pk)]
            if not hit:
                continue
            have = {r["clientId"]: r for r in rows}
            for pk in hit:
                if pk not in have:
                    rows.append(have.setdefault(pk, {"clientId": pk, "userData": {"creationDate": awgserver.amnezia_date()}}))
                have[pk].setdefault("userData", {})["clientName"] = names[pk]
            self._write(t, sc, rows)

    def _rename_after(self, names: dict[str, str]) -> None:
        """Имена в файлах — после дела, которое уже записано: не записались — клиент работает, у имени в файле прежний вид."""
        try:
            self._rename_files(names)
        except Exception as e:  # noqa: BLE001
            log.warning("the client's name is not written: %s", e)

    def delete_client(self, who: str) -> None:
        """Удалить клиента (ключ или номер клиента из устройств — со всеми устройствами) или одно устройство (его ключ). Последнее
        устройство — это сам клиент; осталось одно — клиент снова обычный. Устройство на выключенном сервере, чьих файлов сейчас не
        достать, — отказ до первого удаления: оно осталось бы в них клиентом без правил."""
        with self.e.lock:
            st = self.e.store.snapshot()
            cid = groups.of(st, who)
            if groups.is_cid(cid) and groups.alive(st, groups.members(st, cid)) == [who]:
                who = cid                       # остальные — лишние (gone): с последним видимым уходит весь клиент (Ю1.04)
            if not groups.is_cid(who):
                return self._delete(who)
            pks, title = groups.members(st, who), groups.title(st, who)
            if not pks:
                raise UserError(Msg("err.not_found"))
            have = {p.public_key for t in self._servers() for p in self.load(t)[0].peers}
            if lost := [pk for pk in pks if pk not in have]:
                for p in protos.PROTOS:
                    if p != "awg" and self._proto_server(p) is None:
                        raise UserError(Msg(SERVER_DOWN[p]))
            for pk in pks:
                self._delete(pk, quiet=True, there=pk not in lost)
            self.e.event("info", Msg("ev.user_deleted", name=title))

    def _delete(self, pk: str, quiet: bool = False, there: bool = True) -> None:
        """quiet — удаляется весь клиент: без события и без переименования оставшихся. there — записан ли он на сервере."""
        name = ""
        if there:
            t = self._owner(pk)
            sc, rows = self.load(t)
            if not sc.peer(pk):
                raise UserError(Msg("err.not_found"))
            name = self._name(rows, pk)
            sc.peers = [p for p in sc.peers if p.public_key != pk]
            rows = [r for r in rows if r["clientId"] != pk]
            self._write(t, sc, rows)

        def forget(st):
            left = groups.part(st, pk) if groups.is_cid(groups.of(st, pk)) else None     # правила, лимит и ссылка — клиента
            st.get("keys", {}).pop(pk, None)
            st["clients"].pop(pk, None)
            st.get("limits", {}).pop(pk, None)
            st.get("cps", {}).pop(pk, None)
            st.get("chost", {}).pop(pk, None)
            st.get("dial", {}).pop(pk, None)      # клиента нет — и строк в конфиге: звонить некому
            (st.get("lhost") or {}).pop(pk, None)
            st.get("await_first", {}).pop(pk, None)
            st["shares"] = {k: v for k, v in st.get("shares", {}).items() if v.get("pk") != pk}
            return left
        left = self.e.store.mutate(forget)
        if left or quiet:
            self._left(pk, left, rename=not quiet)
            self.e.traffic.forget(pk)           # посчитанное уже у клиента
        if not quiet:
            self.e.event("info", Msg("ev.user_deleted", name=name))

    def _left(self, pk: str, left: dict | None, rename: bool = True) -> None:
        """Ключ перестал быть устройством (groups.part): посчитанное остаётся у клиента, осталось одно устройство — счёт и имя клиента
        теперь его."""
        if not left:
            return
        if left["gone"]:
            self.e.traffic.forget(left["cid"])
            return
        self.e.traffic.leave(pk, left["cid"], left["base"])
        if left["one"]:
            self.e.traffic.settle(left["cid"], left["one"], left["one_base"])
            if rename:
                self._rename_after({left["one"]: left["title"]})

    def join_check(self, st: dict, to: str, pk: str) -> str:
        """«Из клиентов»: клиент pk с одним устройством становится устройством клиента to. Можно ли; → имя устройства."""
        on = {c["public_key"]: c for c in self.e.clients}
        cid = groups.of(st, to)
        if pk not in on or not any(x in on for x in groups.members(st, cid)):
            raise UserError(Msg("err.not_found"))
        if groups.is_cid(groups.of(st, pk)) or pk == cid or len(groups.alive(st, groups.members(st, cid))) >= groups.DEVICES_MAX:
            raise UserError(Msg("err.bad_value"))
        return groups.dev_name(self.title_of(st, to), on[pk].get("name") or on[pk].get("ip") or pk[:8])

    def join(self, st: dict, to: str, pk: str, mutate) -> None:
        """Ключ, адрес и конфиг — прежние; выход, правила, срок и лимит — клиента to. Клиент to отключён — отключено и устройство
        (файл сервера — раньше настроек: мимо исчерпанного лимита оно не идёт); pk отключали вручную — остаётся отключённым отдельно,
        отключила панель по его сроку или лимиту — работает, как и остальные. mutate — routing.mutate_paths: его соединения, чей путь
        сменился, оборвутся."""
        with self.e.lock:
            name, title = self.join_check(st, to, pk), self.title_of(st, to)
            cid = groups.of(st, to)
            was = {c["public_key"]: c["enabled"] for c in self.e.clients}
            on = groups.client_on(st, cid) if groups.is_cid(cid) else was[cid]
            hand = not was[pk] and not (groups.limit(st, pk).get("auto_off"))
            now = on and not hand
            if was[pk] and not now:
                self.update_client(pk, enabled=False)
            base = self.e.traffic.join(pk)

            def fn(s):
                g = groups.of(s, to)
                if not groups.is_cid(g):
                    g = groups.make(s, g, title)
                    if not on:
                        s["groups"][g]["off"] = True
                # отключённое на сервере включит только проход: до него правила ведут его адрес по прежним, его собственным (Ю1.01)
                groups.add(s, g, pk, name, off=hand, base=base, wait=not (now and was[pk]))
            try:
                mutate(fn)
            except Exception:
                if was[pk] and not now:
                    self.update_client(pk, enabled=True)
                raise
            self._rename_after({pk: groups.label(title, name)})
            self._relist()
            self.e.trigger()

    def detach(self, pk: str, mutate) -> None:
        """«Отделить»: устройство — отдельным клиентом с копией выхода, правил, срока, лимита и скорости; ключ, адрес, конфиг и имя в
        файле сервера («Иван · Телефон») — прежние. Устройство с именем клиента получает к нему протокол: двух «Иванов» не различить."""
        with self.e.lock:
            c = next((c for c in self.e.clients if c["public_key"] == pk), None)
            if c is None or not c.get("client") or not self.e.store.peek(lambda s: pk in (s.get("devices") or {})):
                raise UserError(Msg("err.not_found"))
            name = c["name"]
            if c["device"] == c["client_name"]:
                name = groups.label(c["client_name"], protos.TITLE[c["proto"]])
                self._rename_files({pk: name})
            self._left(pk, mutate(lambda s: groups.detach(s, pk, name)))
            self._relist()
            self.e.trigger()

    def change_proto(self, pk: str, proto: str) -> str:
        """Протокол устройства (или клиента с одним устройством) — другой: новый ключ и адрес на другом сервере — нужен новый конфиг, —
        прежний ключ перестаёт работать. Место в списке, название, выход, правила, срок, лимит, посчитанный трафик и личная ссылка — те
        же. Новое — раньше, чем уходит прежнее: сервер отказал — всё как было; прежнее не удалилось — нового нет. Маскировка и входящий
        адрес у протоколов свои — как у всех. → новый ключ."""
        with self.locked_up([proto]):
            c = next((c for c in self.e.clients if c["public_key"] == pk), None)
            if c is None:
                raise UserError(Msg("err.not_found"))
            if proto == c["proto"]:
                return pk
            st = self.e.store.snapshot()
            dev, name = (st.get("devices") or {}).get(pk), c.get("name") or c.get("ip") or pk[:8]
            new = self.add_devices([{"name": c["device"] if dev else self.title_of(st, pk), "proto": proto, "login": None,
                                     "password": None}], to=pk, swap=True)[0]
            try:
                self.e.store.mutate(lambda s: groups.take_place(s, new, pk))
                if dev and dev.get("off"):
                    self.set_device(new, False)             # отключённое отдельно отключено и дальше
                self._delete(pk, quiet=True)
            except Exception as e:
                if any(self.load(t)[0].peer(pk) is not None for t in self._servers()):
                    self._delete(new, quiet=True)
                    raise
                # прежнего на сервере уже нет — не записались только настройки (кончилось место): новое на его месте и работает, без него
                # клиент остался бы без обоих ключей (Ю1.07). Запись о прежнем — лишняя (gone): не видна и места не занимает
                log.warning("the previous key is off the server, its record is not: %s", e)
            self.e.event("info", Msg("ev.proto_changed", name=name, proto=protos.TITLE[proto]))
            return new

    def sync_devices(self) -> None:
        """Конец прохода, правила с адресами всех устройств стоят: новые устройства, ждавшие их, — включить (add_devices); и то, что
        поменял кто-то другой (прежний выпуск, приложение, правка файла): отключённое там — отключено отдельно, включённое там
        устройство отключённого клиента AmneziaWG — клиент включён с ним одним. Устройство другого протокола, включённое у отключённого
        клиента, — его сервер был выключен, когда клиента отключали: отключить. Не принял сервер прошлое «Отключить» или «Включить»
        (late) — ещё раз. Устройство, которого нет ни на одном сервере, — лишнее (gone, groups.alive), пока не вернётся: решается,
        только когда прочитались файлы всех серверов. Осталась запись об одном — клиент снова обычный. Клиентов из устройств нет — ничего.
        Серверы — каждый сам по себе: отказ одного не держит новые устройства на других (Ю1.08)."""
        st = self.e.store.peek(lambda s: {"groups": copy.deepcopy(s["groups"]), "devices": copy.deepcopy(s.get("devices") or {})}
                               if s.get("groups") else None)
        if not st:
            return
        now = {c["public_key"]: c for c in self.e.clients}
        turn, fix = {}, []                      # включить или отключить; отметки
        for cid, pks in groups.by_client(st).items():
            off = bool(st["groups"][cid].get("off"))
            for pk in pks:
                d = st["devices"][pk]
                if pk not in now:
                    if not d.get("gone") and self.read_all:
                        fix.append((pk, "gone"))
                    continue
                if d.get("gone"):
                    fix.append((pk, "back"))
                on = now[pk]["enabled"]
                want = not off and not d.get("off")
                if d.get("wait"):
                    fix.append((pk, "wait"))
                    if want and not on:
                        turn[pk] = True
                elif d.get("late"):
                    fix.append((pk, "late"))
                    if on != want:
                        turn[pk] = want
                elif on and off and now[pk]["proto"] != "awg":
                    turn[pk] = False
                elif on != want:
                    fix.append((pk, "on" if on else "off"))
        failed = None
        if turn:
            for t in self._servers():
                try:
                    sc, rows = self.load(t)
                    hit = [p for p in sc.peers if p.public_key in turn]
                    for p in hit:
                        p.enabled = turn[p.public_key]
                    if hit:
                        self._write(t, sc, rows)
                except Exception as e:  # noqa: BLE001 — отметки остаются: ещё раз со следующим проходом
                    here = getattr(t, "proto", "awg")
                    fix = [x for x in fix if x[0] not in turn or now[x[0]]["proto"] != here]
                    if not isinstance(e, UserError):
                        failed = e
        if fix:
            def mark(s):
                for pk, what in fix:
                    d = (s.get("devices") or {}).get(pk)
                    if d is None:
                        continue
                    if what == "gone":
                        d["gone"] = True
                        continue
                    d.pop({"wait": "wait", "late": "late", "back": "gone"}.get(what, "off"), None)
                    if what == "off":
                        d["off"] = True
                    elif what == "on" and s["groups"][d["of"]].pop("off", None):
                        L = (s.get("limits") or {}).get(d["of"])
                        if L and L.get("auto_off"):
                            L["auto_off"] = None        # остальные его устройства отключены — следующий проход отметит их отдельно
            self.e.store.mutate(mark)
        for cid in [c for c, pks in groups.by_client(st).items() if len(pks) < 2]:
            def one(s, cid=cid):
                pks = groups.members(s, cid)
                return groups.title(s, cid), pks, (s["devices"].get(pks[0]) or {}).get("base") if pks else None, groups.settle(s, cid)
            title, pks, base, left = self.e.store.mutate(one)
            if left:
                self.e.traffic.settle(cid, left, base)
                self._rename_after({left: title})
        if failed:
            raise failed

    # последнее чтение серверов (list_clients): прочитались ли файлы всех (кого нет в списке, того на серверах нет) и кого пускает каждый
    # работающий сервер VPN; когда и какую разницу sync_live уже передавал
    read_all = True
    _live_keys: dict[str, set] = {}
    _live_tried: dict[str, tuple] = {}

    def sync_live(self) -> None:
        """Кого сервер пускает на самом деле — против его файла (Ю1.11). Правка клиентов — две ступени: записать файл и передать его
        работающему серверу; панель умерла между ними (кончилась память, docker kill) — удалённый или отключённый ходил бы дальше, мимо
        «Блокировать», пока не поправят кого-нибудь ещё. Живой список проход и так читает (list_clients): сошлось — ни одной команды.
        Не сошлось — перечитать оба и передать файл. Сервер не принял или принял, а разница та же — ещё раз через LIVE_RETRY."""
        want: dict[str, set] = {}
        for c in self.e.clients:
            if c["enabled"] and not c.get("srv_off"):
                want.setdefault(c["proto"], set()).add(c["public_key"])
        for t in self._servers():
            p = getattr(t, "proto", "awg")
            have = self._live_keys.get(p)
            if have is None:
                continue
            if have == want.get(p, set()):
                self._live_tried = {k: v for k, v in self._live_tried.items() if k != p}
                continue
            try:
                sc = self.load(t, names=False)[0]
                diff = frozenset({x.public_key for x in sc.peers if x.enabled} ^ set(t.dump()))
                last = self._live_tried.get(p)
                if not diff or last and last[0] == diff and time.monotonic() - last[1] < LIVE_RETRY:
                    continue
                self._live_tried = {**self._live_tried, p: (diff, time.monotonic())}
                log.warning("%s: %d client(s) differ between the running server and its config: applying the config", protos.TITLE[p], len(diff))
                t.sync(sc)
            except Exception as e:  # noqa: BLE001
                log.warning("%s: clients of the running server: %s", protos.TITLE[p], e)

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
        if getattr(t, "proto", "awg") == "socks":
            return self._socks_config(st, sc, rows, p)
        if not priv:
            raise UserError(Msg("usr.no_key"))
        # сервер звонит клиенту сам (сторона B обратного выхода, этап 3.1, часть 6б): в конфиге — ListenPort, Endpoint нет; ни адреса
        # сервера, ни vpn:// (приложение AmneziaVPN такой конфиг не берёт)
        listen = int(awgconf.split_endpoint(st["dial"][pk])[1]) if (st.get("dial") or {}).get(pk) else 0
        if getattr(t, "proto", "awg") == "wg":
            # обычный файл WireGuard (Р10): без параметров маскировки и без vpn:// — это формат приложения AmneziaVPN
            conf = awgserver.client_conf(sc, self.profile(st, sc, pk, "wg"), p, priv, None, listen)
            return {"name": self._name(rows, pk) or p.ip, "conf": conf, "filename": conf_filename(pk), "link": None,
                    "warn_host": not listen and not self.client_host(st, pk, "wg"), "proto": "wg"}
        prof = self.profile(st, sc, pk)
        override = cps.for_client(st.get("cps", {}).get(pk))      # свои I1–I5 клиента
        conf = awgserver.client_conf(sc, prof, p, priv, override, listen)
        name = self._name(rows, pk) or p.ip
        # Название подключения — 8 цифр клиента (conf_label), и в имени файла, и в vpn:// для AmneziaVPN: ни
        # имени клиента, ни адреса сервера (его приложение и так показывает; issue #7). В .conf и QR названия
        # нет вовсе: приложения AmneziaWG берут его из имени файла или спрашивают. name — только для панели.
        return {"name": name, "conf": conf, "filename": conf_filename(pk),
                "link": None if listen else awgserver.vpn_link(sc, prof, p, priv, conf, conf_label(pk), override),
                "warn_host": not listen and not self.client_host(st, pk)}

    # ------------------------------------------------- сервер звонит клиенту сам (сторона B обратного выхода)
    def dial_v6_ok(self) -> bool:
        """Позвонить на адрес IPv6 сервер может: режим хоста и у машины есть публичный IPv6. В режиме контейнера у сети Docker входа
        IPv6 нет (правило «готово к IPv6»: где не работает — отказ у поля)."""
        if config.DRY_RUN:
            return True
        s = server_of(self.e.target) if self.e.target else None
        return getattr(s, "base_kind", getattr(s, "kind", "")) == "host" and bool(hostnet.global_ipv6())

    def sync_dials(self, st: dict) -> None:
        """Клиенты, которым сервер звонит сам (st["dial"]; этап 3.1, часть 6б): в конфиге их сервера — Endpoint (адрес: имя
        разбирается в фоне, Engine.name_ip, и при смене адреса проход пишет новый) и PersistentKeepalive = 25 — без перезапуска
        сервера (`syncconf`). Снятое ("" в записи) — строки панели прочь, keepalive в работающем интерфейсе — 0 (syncconf его не
        снимает, Endpoint ядро помнит до перезапуска — безвредно: клиент звонит сам). Каждый проход, только когда записи есть;
        пишет, только когда в конфиге не то. Сервер, который сейчас не читается или выключен (WireGuard), — в следующий раз.
        В конфиге уже нужный адрес, а сервер звонит не туда и не дозванивается — адрес снова, без записи (_dial_lost, этап 3.1, часть 6в)."""
        dial = st.get("dial") or {}
        if not dial:
            return
        done: list[str] = []
        live = {c.get("public_key"): c.get("live") for c in self.e.clients or ()}
        with self.e.lock:
            try:
                servers = self._servers()
            except UserError:
                return
            for t in servers:
                if getattr(t, "proto", "awg") not in protos.CONFIGS:
                    continue                    # пользователи SOCKS5 — не VPN: звонить нечем
                try:
                    sc, _rows = self.load(t, names=False)
                except UserError:
                    continue
                v6 = self.dial_v6_ok()
                changed, quiet, recall = False, [], []
                limit = awgconf.rekey_after(sc.params()) + DIAL_LOST_AFTER
                for p in sc.peers:
                    if p.public_key not in dial:
                        continue
                    want = dial[p.public_key]
                    if want:
                        host, port = awgconf.split_endpoint(want)
                        ip = self.e.name_ip(host)
                        ip = ip if ip and (v6 or ":" not in ip) else ""
                        ep = awgconf.hostport(ip, port) if ip else ""
                        extra = awgserver.dial_extra(p, ep)
                        if ep and extra == p.extra and _dial_lost(live.get(p.public_key), ep, limit):
                            recall.append((p.public_key, ep))
                    else:
                        extra = awgserver.undial_extra(p)
                        done.append(p.public_key)
                        if p.enabled and dict(p.extra).get("PersistentKeepalive"):
                            quiet.append(p.public_key)
                    if extra != p.extra:
                        p.extra, changed = extra, True
                for pk, ep in recall:
                    try:
                        t.native([t.awg_bin, "set", t.iface, "peer", pk, "endpoint", ep], timeout=10)
                        log.info("dial: the server called %s again", ep)
                    except Exception as e:  # noqa: BLE001 — интерфейса нет (перезапускается): поднимется с адресом из файла
                        log.info("dial again: %s", e)
                if not changed:
                    continue
                try:
                    self._write(t, sc)
                except Exception as e:  # noqa: BLE001
                    log.warning("dial: %s", e)
                    done = [pk for pk in done if not sc.peer(pk)]
                    continue
                for pk in quiet:
                    try:
                        t.native([t.awg_bin, "set", t.iface, "peer", pk, "persistent-keepalive", "0"], timeout=10)
                    except Exception as e:  # noqa: BLE001 — без интерфейса (выключен, перезапускается) keepalive и так нет
                        log.info("dial off: %s", e)
        if done:
            def clear(s):           # снятое и убранное из конфига — из записи; снова отмеченное за это время — остаётся
                m = s.get("dial") or {}
                for pk in done:
                    if not m.get(pk):
                        m.pop(pk, None)
            self.e.store.mutate(clear)

    def _socks_config(self, st: dict, sc: ServerConf, rows: list[dict], p) -> dict:
        """Что нужно для подключения к прокси (этап 2.4, часть 3б2; окно клиента, личная страница и бот — этап 3.2, часть 5, Р28): не
        конфиг VPN, а адрес и порт, логин, пароль, ссылка tg://socks (Telegram) и «одной строкой» socks5://. Адрес —
        входящий адрес протокола (client_host); в ссылках — одной функцией (awgserver.url_host: IPv6 — в скобках, у
        tg://socks — без)."""
        from . import socksbox
        pk = p.public_key
        host = self.client_host(st, pk, "socks") or "SERVER_IP"
        warn, local = not self.client_host(st, pk, "socks"), []
        if not protos.socks_accept(st)["internet"]:
            # одна «Из локальной сети» (Р28): снаружи порт молчит — 127.0.0.1 (программы на самом сервере) или выбранный в окне клиента
            # адрес сервера в локальной сети («Адрес в ссылке», lhost); его больше нет у сервера — снова 127.0.0.1
            local = socksbox.local_hosts()
            own = (st.get("lhost") or {}).get(pk)
            host, warn = own if own in local else local[0], False
        login, pw = socksbox.login_of(p)
        return {"name": self._name(rows, pk) or p.ip, "proto": "socks", "conf": None, "filename": None,
                "server": host, "port": sc.port, "at": f"{awgserver.url_host(host)}:{sc.port}", "login": login, "password": pw,
                "link": socksbox.tg_link(host, sc.port, login, pw), "url": socksbox.proxy_url(host, sc.port, login, pw),
                "warn_host": warn, "local_hosts": local}

    # что бывает в `PUT /api/server`: у каждого протокола — поля его набора (protos.FIELDS) и свои: выключатель, порт, подсеть;
    # у AmneziaWG (вверху тела) — ещё адрес панели, маскировка и общий DNS. Остальное — ошибка у поля, а не молчаливое
    # «сохранено» (api/server; у SOCKS5 — с этапа 2.4, части 4, у всех — Ч2б.01)
    KEYS = {
        "awg": frozenset({"awg_on", "confirm", "port", "address", "public_host", "params", *protos.DNS_FIELDS, *protos.FIELDS["awg"]}),
        "wg": frozenset({"on", "confirm", "port", "address", *protos.FIELDS["wg"]}),
        "socks": frozenset({"on", "confirm", "port", "address", *protos.FIELDS["socks"]}),
    }

    def update_socks(self, body, ask_only: bool = False) -> dict:
        """Сервер SOCKS5 через API (`PUT /api/server` с `socks`; этап 2.4, части 3б2 и 4; вкладка — часть 4б): выключатель
        (С31: без записи — выключен), его поля (Р26 — адреса, «видят контейнеры Docker», ограничение скорости; Р27 —
        «Принимать подключения»: та же проверка, что у всех протоколов, _section_patch), порт (TCP и UDP: одна проверка
        портов на все протоколы — wginput.port_problem — по занятым и TCP, и UDP, и пробой самих сокетов: порт откроет
        панель в сети хоста) и подсеть (Р26, С24: меняется и при пользователях — их адреса программам не видны; одна
        проверка подсетей на все протоколы — _subnet_ok; пользователи не помещаются — ошибка у поля). Сначала всё
        проверяется (ask_only — только проверить и спросить: api/server — все вопросы до первой записи), потом файл
        панели, потом настройки. Порт — проход передаёт программе новый (открытые TCP не рвутся); подсеть — вход делается
        заново (пользователи переподключаются один раз; в режиме хоста прежде — его кабель и пересылка прежней подсети).
        Сразу — вход (_sync_socks_input: файл программы с новыми «Принимать подключения» — reload обрывает соединения
        снятой стороны; файрвол порта). → {"socks": socks_view, "configs": клиентам нужны новые ссылки}."""
        from . import socksbox, wginput
        if not isinstance(body, dict):
            raise UserError(Msg("err.bad_value"))
        with self.e.lock:
            t = self.e.target
            real = getattr(t, "kind", None) in ("router", "host")
            st = self.e.store.snapshot()
            on = check_flag(body["on"]) if "on" in body else protos.is_on(st, "socks")
            patch = self._section_patch("socks", body, st)
            hd = socksbox.host_dir() if real else None
            sc = socksbox.read_conf(hd) if hd else None
            if ("port" in body or body.get("address")) and sc is None:
                raise UserError(Msg("srv.socks_no_conf", field="port" if "port" in body else "address"))
            if "out_hosts" in body or "extra_hosts" in body or body.get("address"):
                self._not_clients_net(sc, body, patch, st, proto="socks", others=self._other_nets("socks"))
            port = net = None
            if "port" in body:
                try:
                    awg_port = self.load(self._alive(server_of(t)), names=False)[0].port
                except Exception:  # noqa: BLE001
                    awg_port = None
                try:
                    wg_port = (wginput.read_conf() or awgserver.ServerConf()).port
                except Exception:  # noqa: BLE001
                    wg_port = None
                bad = wginput.port_problem(body["port"], sc.port,
                                           used=wginput.udp_ports_in_use() | socksbox.tcp_ports_in_use(),
                                           others=[awg_port, wg_port, *system.awg_held_ports()], proto="socks")
                if bad:
                    raise UserError(bad)
                if int(body["port"]) != sc.port:
                    port = int(body["port"])
                    if not socksbox.port_free(port):
                        raise UserError(Msg("srv.port_busy", port=port))
            if body.get("address") and not self._same_subnet(body["address"], sc):
                net = self._subnet_ok(body["address"], "socks")
                if len(sc.peers) > socksbox.capacity(net):
                    raise UserError(Msg("srv.socks_subnet_small", net=net, n=len(sc.peers)))
            if body.get("confirm") is False:
                ask = {}
                if "out_hosts" in body or "out_main" in body or "extra_hosts" in body:
                    ask.update(self._addr_changes(st, patch, "socks") or {})
                if ask:
                    return {"confirm": ask}
            if ask_only:
                return {}
            links = False
            if port or net:
                if net and getattr(t, "kind", None) == "host":
                    # кабель и пересылка прежней подсети — раньше, чем файл назовёт новую (host_down читает подсеть из него)
                    for line in socksbox.host_down(t.native, hd):
                        log.info("SOCKS5 input: %s", line)
                socksbox.set_server(hd, port=port, net=net)
                if net and socksbox.exists():
                    socksbox.recreate()             # страж и маршрут local прежней подсети — с прежним контейнером
                links = bool(port)
                if port:
                    self.e.event("warn", Msg("ev.socks_port", port=port))
                if net:
                    self.e.event("warn", Msg("ev.socks_subnet", net=net))
            reconnect = False
            if patch:
                before = self.client_host(st, None, "socks")
                old_st = st

                def apply(s):
                    protos.edit(s, "socks").update(patch)
                    self._tidy(s, "socks")
                self.e.store.mutate(apply)
                st = self.e.store.snapshot()
                links = links or self.client_host(st, None, "socks") != before
                reconnect = getattr(self.e, "note_change", lambda a, b: False)(old_st, st)
            if on != protos.is_on(st, "socks"):
                def turn(s):
                    protos.edit(s, "socks")[protos.switch_key("socks")] = on
                self.e.store.mutate(turn)
                st = self.e.store.snapshot()
            sync = getattr(self.e, "_sync_socks_input", None)
            if t is not None and callable(sync) and (patch or port or net or "on" in body):
                sync(t, st)             # сразу: выключили — порт закрыт до ответа; галочки и порт — программа и файрвол
            self.e.trigger()
            return {"socks": self.socks_view(self.e.store.snapshot()), "configs": links,
                    **({"reconnect": True} if reconnect else {})}

    def socks_view(self, st: dict | None = None) -> dict:
        """Сервер SOCKS5 для API (этап 2.4, часть 4; вкладка — часть 4б, Р26, Р29): выключатель и поля его набора, порт и
        подсеть из файла панели, сколько пользователей, работает ли вход и где (контейнер — связь с маршрутизатором, хост —
        «кабель»), слушает ли программа порт, кто сейчас подключён и «Неверный пароль за сутки: N · с M адресов» (С28 — по
        stats программы, без ожидания: не ответила — нули), слушает ли порт IPv6 и адреса для своих программ (Р27: строка
        при одной «Из локальной сети»). Демо — available: false (входа нет)."""
        from . import socksbox, socksinput
        st = st or self.e.store.snapshot()
        t = self.e.target
        out = {"available": getattr(t, "kind", None) in ("router", "host"), **self.proto_view(st, "socks")}
        if not out["available"]:
            return out
        hd = socksbox.host_dir()
        sc = socksbox.read_conf(hd) if hd else None
        srv = server_of(t, "socks")
        stats = {}
        if srv is not None:
            try:
                got = socksbox.control(srv.hd, {"op": "stats"}, timeout=2)
                stats = got if isinstance(got, dict) else {}
            except (OSError, ValueError):
                stats = {}
        out.update({"port": sc.port if sc else None, "address": str(sc.network.network) if sc else "",
                    # последний запасной порт UDP (Ш2.01): «откройте в файрволе…» называет все
                    "udp_last": [sc.port, *socksinput.extra_ports(sc.port)][-1] if sc else None,
                    "users": len(sc.peers) if sc else 0, "running": srv is not None,
                    "kind": "host" if t.kind == "host" else "container", "iface": config.SOCKS_IFACE,
                    "listening": bool(sc and stats and socksbox.port_ok(stats, sc.port)),
                    "online": socksbox.online(stats),
                    "fails_day": int(stats.get("fails_day") or 0), "fail_addrs_day": int(stats.get("fail_addrs_day") or 0),
                    # порт слушает и IPv6 (сокеты панели в сети хоста — С25): строка «порт не принимает по IPv6» у
                    # входящего адреса IPv6 — по нему, как у WireGuard
                    "v6_listen": bool(sc) and hostnet.udp6_listening(sc.port),
                    # адреса для своих программ (Р27): оранжевая строка «Порт закрыт снаружи…» видна, как только сняли «Из
                    # интернета», ещё до сохранения (Р21) — поэтому всегда, а не только при сохранённой одной «локальной»
                    "local_hosts": socksbox.local_hosts()})
        return out

    @staticmethod
    def _name(rows: list[dict], pk: str) -> str:
        r = next((r for r in rows if r["clientId"] == pk), None)
        return ((r or {}).get("userData") or {}).get("clientName") or pk[:8]

    # -------------------------------------------------------------- сервер
    VIEW_WAIT = 5.0             # с: сколько вкладка «Сервер» ждёт проход, когда процесса сервера уже нет

    def server_view(self, watch: bool = False) -> dict:
        """Вкладка «Сервер» (watch — она открыта у человека: _dns_view). Процесса сервера уже нет, а Docker о нём ничего не сказал (упал, запускается, остановлен между двумя
        проходами) — подождать проход, он найдёт цель заново, и только потом «Сервер не найден» (Ч2б2.16). Ждать — без замка
        движка: проходу нужен он же."""
        end = time.monotonic() + self.VIEW_WAIT
        while True:
            try:
                return self._server_view(watch)
            except UserError:
                t = self.e.target
                s = server_of(t) if t else None
                if not isinstance(s, system.ContainerTarget) or not s.gone() or time.monotonic() >= end:
                    raise
            self.e.trigger()
            time.sleep(0.25)

    def _server_view(self, watch: bool = False) -> dict:
        st = self.e.store.snapshot()
        t = self.e.target
        if not t:
            return {"exists": False}
        t = self._alive(server_of(t))
        # контейнера AmneziaWG (или сервера на хосте) нет вовсе (Ч2а2.01): вкладка — как всегда: DNS, WireGuard и SOCKS5 ведут
        # отсюда; файлов нет — у AmneziaWG пустые поля (absent), на хосте — форма «Создать сервер»
        gone = isinstance(t, system.AwgOff) and t.missing
        if not t.exists and not gone:
            return {"exists": False, "kind": t.kind, "can_init": t.kind == "host"}
        sc, _ = self.load(t)
        s = st["settings"]
        params = sc.params()
        net = sc.network
        awg_on = protos.is_on(st, "awg")
        return {
            # выключатель (этап 2.3, часть 1б; Р3): выключены оба — ни один клиент не подключится (оранжевая строка, часть 4);
            # kind — чем он был бы включённым (выключенный — его файлы, system.AwgOff)
            "awg_on": awg_on, "running": not isinstance(t, system.AwgOff), "failed": self._failed("awg"),
            # остановлен командой Docker при включённом выключателе (часть 1г): строка «запустите его или выключите» — часть 4
            "hand": bool(getattr(t, "hand", False)),
            # включён, а контейнер не запускается (Ш3.10): почему — строкой под выключателем
            "down": t.off_msg() if getattr(t, "down", None) is not None else None,
            "gone": gone, "absent": gone and not t.exists,
            "can_init": gone and not t.exists and getattr(t, "base_kind", "") == "host",
            # порт, подсеть или маскировка поменяны выключенному — применятся при включении (часть 1г; строка — часть 4)
            "pending": isinstance(t, system.AwgOff) and (last := system.awg_off_last()) is not None
            and not sc.same_interface(last),
            "all_off": not any(protos.is_on(st, p) for p in protos.PROTOS),
            "exists": True, "kind": getattr(t, "base_kind", t.kind), "iface": t.iface, "conf": t.conf_path,
            # подсеть, а не адрес сервера с маской: на хосте в Address стоит 10.8.1.1/24 (сервер — первый адрес),
            # у AmneziaVPN — 10.8.1.0/24, и «10.8.1.1/24» в поле «Подсеть» выглядело ошибкой (#26)
            "port": sc.port or None, "address": str(net.network) if net else "",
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
            "docker_visible": bool(s.get("docker_visible")),      # клиенты видят контейнеры Docker (1.26.0, Л1.08)
            "client_to_client": protos.c2c(st, "awg"),            # клиенты видят друг друга (Ф1-04; галочка — этап 2.3)
            "shaping": s.get("shaping") or {},
            # протоколы на «Сервере» — все, по порядку (Р1): у каждого свой набор полей (у SOCKS5 — Р26, этап 2.4, часть 4б)
            "protos": list(protos.PROTOS),
            "panel_dns_addr": self._dns_live() or panel_dns_addr(sc),
            # строка «DNS в конфигах» (Р2; этап 2.3, часть 4): то, что выдаётся в конфигах его клиентов, — той же функцией
            "dns_configs": dns_shown(profile_dns(s, sc, self._dns_live())),
            # DNS на сервере — одна программа на все протоколы (этап 2.4, часть 2б): общий блок над выбором протокола (Р30)
            "panel_dns_state": self._dns_view(watch),
            # адреса DNS на сервере в конфигах клиентов каждого включённого протокола (подсказка общего блока)
            "panel_dns_addrs": self._dns_addrs(st, sc),
            "panel_dns_enc": dns_encrypt(s),
            "client_mtu": int(s.get("client_mtu") or DEFAULT_MTU),
            "client_keepalive": s.get("client_keepalive") or "",
            "keepalive_auto": awgserver.default_keepalive(params),
            "server_pub": self.server_pub(sc) if sc.get("PrivateKey") else "",
            "wg": self.wg_view(st),                     # сервер WireGuard (этап 2.2) и его поля (этап 2.3, С10)
            "socks": self.socks_view(st),               # вход SOCKS5 и его поля (этап 2.4, часть 4; вкладка — часть 4б)
        }

    def _failed(self, proto: str) -> bool:
        """Прошлый проход видел сервер протокола лежащим (Engine.servers_now: интерфейса нет, вход закрыт — страж не встал):
        «Состояние» вкладки говорит то же, что шапка панели (Ч2б2.14), хотя контейнер и работает."""
        servers = getattr(self.e, "servers", None)
        return isinstance(servers, dict) and servers.get(proto) == "down"

    # ------------------------------------------------------------ сервер WireGuard (этап 2.2; его поля — этап 2.3)
    def proto_view(self, st: dict, proto: str) -> dict:
        """Поля протокола для API (С10): адреса, «видят контейнеры» и «видят друг друга», MTU и keepalive, ограничение
        скорости. У AmneziaWG те же имена лежат прямо в server_view. DNS — общий (один на все протоколы, этап 2.4, часть
        2б) — в server_view."""
        sec = protos.section(st, proto)
        out = {"on": protos.is_on(st, proto), "failed": self._failed(proto),
               "client_host": sec.get("client_host") or "",
               "extra_hosts": sec.get("extra_hosts") or [],
               "out_hosts": srcaddr.out_hosts_of(st, proto),
               "out_main": srcaddr.main(st, proto),
               "docker_visible": bool(sec.get("docker_visible")),
               "shaping": sec.get("shaping") or {}}
        # только поля его набора (protos.FIELDS): у SOCKS5 нет MTU, keepalive и «видят друг друга» (Р26), есть «Принимать
        # подключения» (Р27)
        f = protos.FIELDS[proto]
        if "client_to_client" in f:
            out["client_to_client"] = protos.c2c(st, proto)
        if "client_mtu" in f:
            out["client_mtu"] = int(sec.get("client_mtu") or protos.DEFAULT_MTU.get(proto, 0)) or None
        if "client_keepalive" in f:
            out["client_keepalive"] = sec.get("client_keepalive") or ""
            out["keepalive_auto"] = protos.DEFAULT_KEEPALIVE.get(proto, "")
        if "accept" in f:
            out["accept"] = protos.socks_accept(st)
        return out

    def wg_view(self, st: dict | None = None) -> dict:
        """Сервер WireGuard для API: выключатель (С7), порт и подсеть из конфига на диске, работает ли он, и его поля на
        «Сервере» (С10). Режим контейнера — вход awg-router-wg, режим хоста — служба на хосте; демо — available: false."""
        from . import wginput
        st = st or self.e.store.snapshot()
        t = self.e.target
        out = {"available": getattr(t, "kind", None) in ("router", "host"), **self.proto_view(st, "wg")}
        if not out["available"]:
            return out
        sc = wginput.read_conf()
        w = server_of(t, "wg")
        out.update({"port": sc.port if sc else None, "address": str(sc.network.network) if sc else "",
                    "subnet_locked": bool(sc and sc.peers), "running": w is not None,
                    # «Где работает» и интерфейс (этап 2.3, часть 4): тем же режимом, что AmneziaWG (С3), — вход в
                    # маршрутизаторе или служба на хосте
                    "kind": "host" if t.kind == "host" else "container", "iface": config.WG_IFACE,
                    "v6_listen": bool(sc) and hostnet.udp6_listening(sc.port),
                    # адрес DNS на сервере в конфигах его клиентов (этап 2.3, часть 1в; строка «DNS в конфигах» — часть 4)
                    "panel_dns_addr": self._dns_live("wg") or (panel_dns_addr(sc) if sc else None),
                    # строка «DNS в конфигах»: что выдаётся в конфигах его клиентов — той же функцией, что сами конфиги
                    "dns_configs": dns_shown(profile_dns(st["settings"], sc, self._dns_live("wg")) if sc else None)})
        return out

    def _wg_conf_inputs(self, st: dict) -> tuple:
        """Что из настроек WireGuard попадает в конфиги его клиентов (кроме порта и DNS): адрес, MTU, keepalive."""
        sec = protos.section(st, "wg")
        return (protos.get(st, "wg", "client_host") or self.public_host(st), sec.get("client_mtu"),
                sec.get("client_keepalive"))

    def _dns_addrs(self, st: dict, sc: ServerConf) -> list[str]:
        """Адреса DNS на сервере в конфигах клиентов включённых протоколов (подсказка общего блока DNS, Р30): у каждого —
        адрес его сервера (режим хоста — где слушает программа, контейнер — адрес сервера в VPN)."""
        from . import wginput
        out = []
        for p in protos.PROTOS:
            if p == "awg":
                a = self._dns_live() or panel_dns_addr(sc)
            elif p not in protos.CONFIGS or not protos.is_on(st, p) or \
                    getattr(self.e.target, "kind", None) not in ("router", "host"):
                continue                # у SOCKS5 конфигов нет: имена программа входа спрашивает сама
            else:
                w = wginput.read_conf()
                a = self._dns_live(p) or (panel_dns_addr(w) if w else None)
            if a and a not in out:
                out.append(a)
        return out

    def update_wg(self, body, ask_only: bool = False) -> dict:
        """Сервер WireGuard через API (`PUT /api/server` с `wg`; поля «Сервера» — часть 4 этапа 2.3): выключатель (С7:
        выключен — контейнер входа остановлен и без автозапуска), порт (С9: занят — ошибка у поля, Р6; пересоздаётся только
        вход WireGuard — клиенты AmneziaWG и выходы этого не замечают; не поднялся на новом — прежний порт обратно, как у
        AmneziaWG), подсеть (С8: пока у него нет клиентов; одна проверка на все подсети — wginput.clash, и мимо связи) и
        его поля (С10, _section_patch — та же проверка, что у AmneziaWG). Сначала всё проверяется, потом конфиг сервера
        (не поднялся — ошибка, настройки не тронуты), потом настройки. Выключенному порт и подсеть меняются только в
        конфиге: включат — уже на них. → {"wg": …, "configs": новые конфиги клиентам WireGuard нужны}. ask_only — только
        проверить и спросить (api/server.put_server: все вопросы — до первой записи), ничего не записывая."""
        from . import wginput
        if not isinstance(body, dict):
            raise UserError(Msg("err.bad_value"))
        with self.e.lock:
            t = self.e.target
            # настройки протокола пишутся и без сервера (демо — вкладка «Сервер» в браузере, часть 4); порт и подсеть —
            # только у настоящего сервера WireGuard (режим контейнера или хоста)
            real = getattr(t, "kind", None) in ("router", "host")
            st = self.e.store.snapshot()
            on = check_flag(body["on"]) if "on" in body else self.e.wg_on(st)
            patch = self._section_patch("wg", body, st)
            hd = wginput.host_dir() if real else None
            sc = wginput.read_conf(hd) if hd else None
            if ("port" in body or body.get("address")) and sc is None:
                raise UserError(Msg("srv.no_wg"))
            if "out_hosts" in body or "extra_hosts" in body or body.get("address"):
                self._not_clients_net(sc, body, patch, st, proto="wg", others=self._other_nets("wg"))
            port = net = None
            if "port" in body:
                try:
                    awg_port = self.load(self._alive(server_of(t)), names=False)[0].port
                except Exception:  # noqa: BLE001
                    awg_port = None
                # и порт «последнего рабочего» выключенного AmneziaWG (часть 1г): к нему вернёт неудачное включение
                bad = wginput.port_problem(body["port"], sc.port,
                                           others=[awg_port, self._socks_port(), *system.awg_held_ports()], proto="wg")
                if bad:
                    raise UserError(bad)
                port = int(body["port"]) if int(body["port"]) != sc.port else None
            if body.get("address") and not self._same_subnet(body["address"], sc):
                if sc.peers:
                    raise UserError(Msg("srv.subnet_locked"))
                net = self._subnet_ok(body["address"], "wg")
            # вопрос до сохранения, как у AmneziaWG (браузер шлёт confirm: false, потом true): что уйдёт с машины, у каких
            # клиентов сменится адрес в конфиге (DNS — общий: вопрос о нём задаёт update_server)
            if body.get("confirm") is False:
                ask = {}
                if "out_hosts" in body or "out_main" in body or "extra_hosts" in body:
                    ask.update(self._addr_changes(st, patch, "wg") or {})
                if ask:
                    return {"confirm": ask}
            if ask_only:
                return {}
            configs = False
            if port or net:
                old = wginput.set_server(hd, port=port, net=net, host_mode=t.kind == "host")
                configs = True
                if self.e.wg_on(st):
                    self._wg_live(t, st, hd, old, Msg("srv.port_failed", port=port) if port else
                                  Msg("srv.subnet_failed", net=net), drop_net=str(sc.network.network) if net else None)
                if port:
                    self.e.event("warn", Msg("ev.wg_port", port=port))
                if net:
                    self.e.event("warn", Msg("ev.wg_subnet", net=net))
            if patch:
                before = self._wg_conf_inputs(st)
                old_st = st

                def apply(s):
                    protos.edit(s, "wg").update(patch)
                    self._tidy(s, "wg")
                self.e.store.mutate(apply)
                st = self.e.store.snapshot()
                configs = configs or self._wg_conf_inputs(st) != before
                # убранный с машины исходящий адрес — ручная смена пути: обрыв таких соединений
                reconnect = getattr(self.e, "note_change", lambda a, b: False)(old_st, st)
            else:
                reconnect = False
            if "on" in body and on != self.e.wg_on(st):
                def turn(s):
                    protos.edit(s, "wg")[protos.switch_key("wg")] = on
                self.e.store.mutate(turn)
                st = self.e.store.snapshot()
                self.e._sync_wg_input(t, st)        # сразу: выключили — вход остановлен до ответа
                why = getattr(self.e, "wg_off_fail", None)
                if not on and isinstance(why, (str, Msg)):                  # не остановился — ошибка у выключателя, как у AmneziaWG (Ч2а5.03)
                    self.e.trigger()
                    raise UserError(Msg("ev.wg_off_failed", error=why))
            self.e.trigger()
            return {"wg": self.wg_view(self.e.store.snapshot()), "configs": configs,
                    **({"reconnect": True} if reconnect else {})}

    def _subnet_ok(self, value, proto: str) -> str:
        """Новая подсеть клиентов протокола → она же строкой (10.8.2.0/24) или ошибка у поля. Одна проверка на все
        подсети (С8, проверка Ц, Ц1-01): вид (subnet_shape_ok), не на подсети другого протокола (wginput.clash: протокол
        клиента в маршрутизаторе — это его подсеть), не на сети связи маршрутизатора (связь ставится мимо подсетей
        входов, Ц1-03, — новая подсеть не должна лечь на неё) и не на сети самого сервера (Docker, его адреса; Ч2а6.05)."""
        try:
            i = ipaddress.ip_interface(str(value))
        except ValueError:
            raise UserError(Msg("srv.bad_subnet")) from None
        if not subnet_shape_ok(i.network):
            raise UserError(Msg("srv.bad_subnet"))
        hit = self.subnet_clash(str(i.network), self._other_nets_of(proto))
        if hit and hit[0] == "link":
            raise UserError(Msg("srv.subnet_link", net=hit[1]))
        if hit and hit[0] == "here":
            raise UserError(Msg("srv.subnet_here", net=hit[1]))
        if hit:
            # протокол той подсети, с которой пересеклось (при трёх протоколах — не первый чужой, этап 2.3, часть 1б)
            p, n = hit
            raise UserError(Msg("srv.subnet_wg", net=n) if proto == "awg" and p == "wg" else
                            Msg("srv.subnet_proto", proto=protos.TITLE.get(p, p), net=n))
        return str(i.network)

    def subnet_clash(self, net: str, others) -> tuple[str, str] | None:
        """Одна проверка подсети клиентов протокола на все пути (С8, проверка Ц, Ц1-01, Ц1-03): смена на «Сервере»
        (_subnet_ok) и восстановление копии (api/backup, этап 2.3, С16). Не на подсети другого протокола (others — пары
        (протокол, подсеть): с диска, у выключенного тоже, и «последний рабочий» выключенного AmneziaWG; у копии — подсети,
        которые будут после восстановления), не на сети связи маршрутизатора (связь ставится мимо подсетей входов —
        новая подсеть не должна лечь на неё) и не на сети самого сервера (wginput.own_net_clash: сети Docker, его адреса). Это
        только о новой подсети: та, что у протокола уже стоит, сюда не приходит (копия этого же сервера должна вернуться).
        → (протокол, его подсеть), ("link", сеть связи) или ("here", сеть сервера) — с чем пересеклось; None."""
        from . import wginput
        for p, n in others:
            if n and wginput.clash(net, str(n)):
                return p, str(n)
        link = (getattr(self.e.target, "link", None) or {}).get("subnet") \
            if getattr(self.e.target, "kind", None) == "router" else None
        if link and wginput.clash(net, link):
            return "link", link
        if getattr(self.e.target, "kind", None) in ("router", "host"):
            here = wginput.own_net_clash(net, skip=(getattr(server_of(self.e.target), "iface", None),))
            if here:
                return "here", here
        return None

    def _wg_live(self, t, st: dict, hd: str, old: str, fail: Msg, drop_net: str | None = None) -> None:
        """Работающий сервер WireGuard — на новый порт или подсеть: в режиме контейнера пересоздать только его вход
        (wginput.recreate, затем проход по входу WireGuard — тот же порядок, что при создании: файл стража на месте, к связи
        до запуска). Интерфейс не поднялся за RESTART_UP_SECS — прежний конфиг и прежний контейнер обратно, ошибка у поля.
        Режим хоста — перезапуск его службы (правила панели от порта не зависят), порт — в ufw, если он включён; прежняя
        подсеть — её MASQUERADE прочь (PostDown при перезапуске читает уже новый файл); не поднялся — прежний конфиг и
        перезапуск."""
        from . import wginput
        if getattr(t, "kind", None) == "host":
            w = server_of(t, "wg")
            if w is None:
                return                          # служба не работает: новое возьмёт её запуск (_wg_host_up)
            try:
                w.restart()
            except Exception as e:  # noqa: BLE001
                log.warning("WireGuard server on the host: %s", e)
            if w.stays_up():
                sc = wginput.read_conf(hd)
                if sc is not None:
                    system.open_firewall_udp(w, sc.port)
                if drop_net:
                    w.native(["sh", "-c", awgserver.drop_nat_cmd(drop_net)], check=False, timeout=30)
                return
            log.warning("WireGuard server did not come up: the previous config is back")
            wginput.put_back(hd, old)
            try:
                w.restart()
            except Exception as e:  # noqa: BLE001
                log.warning("WireGuard server with the previous config: %s", e)
            raise UserError(fail)
        wginput.recreate()
        self.e._sync_wg_input(t, st)
        w = server_of(t, "wg")
        if w is not None and w.stays_up():
            return
        log.warning("WireGuard input did not come up: the previous config is back")
        wginput.put_back(hd, old)
        try:
            wginput.recreate()
            self.e._sync_wg_input(t, st)
        except Exception as e:  # noqa: BLE001
            log.warning("WireGuard input with the previous config: %s", e)
        raise UserError(fail)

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
        # выключенный (system.AwgOff) — тем, чем он был бы включённым: его start.sh читается и у остановленного (часть 1г)
        if getattr(t, "base_kind", t.kind) != "container" or config.DRY_RUN:
            return True
        return "/^Address/" in (t.read_file("/opt/amnezia/start.sh") or "")     # строка нашего start.sh, и прежних образов тоже

    # ------------------------------------------------------- настройки по протоколам (этап 2.3, С10)
    def _section_patch(self, proto: str, body: dict, cur: dict) -> dict:
        """Поля протокола из формы «Сервера» → проверенные значения. Одна проверка на вещь — те же функции у AmneziaWG и
        WireGuard (и у входа SOCKS5 этапа 2.4), их же зовёт восстановление копии (подводный камень 9). Только проверяет:
        пишет _tidy вместе с остальным. cur — состояние до сохранения. DNS — общий у всех протоколов: _dns_patch."""
        sec = protos.section(cur, proto)
        patch = {}
        if "extra_hosts" in body:
            patch["extra_hosts"] = parse_extra_hosts(body["extra_hosts"])
        if "out_hosts" in body:               # дополнительные исходящие адреса (1.25.0): только IPv4
            try:
                patch["out_hosts"] = srcaddr.parse_out_hosts(body["out_hosts"])
            except srcaddr.AddrError as e:
                raise UserError(e.msg) from None
            # на машине — адреса всех протоколов (srcaddr.out_hosts): номеров меток и таблиц — OUT_HOSTS_MAX на всех
            union = list(dict.fromkeys(a for p in protos.PROTOS for a in (
                patch["out_hosts"] if p == proto else srcaddr.out_hosts_of(cur, p))))
            if len(union) > srcaddr.OUT_HOSTS_MAX:
                raise UserError(Msg("srv.out_hosts_max", n=srcaddr.OUT_HOSTS_MAX))
        mine = patch.get("out_hosts", srcaddr.out_hosts_of(cur, proto))
        if "out_main" in body:                # основной исходящий: "" — адрес системы
            m = str(body["out_main"] or "").strip()
            if m and m not in mine:
                raise UserError(Msg("srv.bad_out_main"))
            patch["out_main"] = m
        elif "out_hosts" in body and srcaddr.main(cur, proto) and srcaddr.main(cur, proto) not in mine:
            raise UserError(Msg("srv.out_main_removed", addr=srcaddr.main(cur, proto)))   # основной — сначала другой
        if "client_host" in body:
            ch = str(body["client_host"] or "").strip().strip("[]")
            extra = patch.get("extra_hosts", sec.get("extra_hosts") or [])
            if ch and ch not in extra:               # домен — только из дополнительных адресов
                try:
                    ch = str(ipaddress.ip_address(ch.replace("%", " ")))     # зона IPv6 — отказ (Л4.04)
                except ValueError:
                    raise UserError(Msg("srv.bad_client_host")) from None
            patch["client_host"] = ch
        for k in ("docker_visible", "client_to_client"):
            if k in body:
                patch[k] = check_flag(body[k])
        if "client_mtu" in body:
            patch["client_mtu"] = check_mtu(body["client_mtu"])
        if "client_keepalive" in body:
            patch["client_keepalive"] = check_keepalive(body["client_keepalive"], ranges=proto == "awg")
        if "accept" in body and "accept" in protos.FIELDS[proto]:     # вход SOCKS5 (Р27; этап 2.4, часть 4)
            patch["accept"] = check_socks_accept(body["accept"])
        if "shaping" in body:                 # общее ограничение скорости клиентов протокола (Р4; очереди — этап 2.3, часть 3)
            from . import checks
            with checks.field("shaping" if proto == "awg" else f"{proto}.shaping"):
                patch["shaping"] = checks.shaping_limits(body["shaping"], strict=True)
        return patch

    @staticmethod
    def _dns_patch(body: dict) -> dict:
        """Настройки DNS из формы «Сервера» → проверенные: серверы DNS, «DNS на сервере», шифрование — общие у всех
        протоколов (один DNS — владелец 2026-12-10 12:29; блок над выбором протокола, Р30), лежат в settings, как в 1.26.0.
        Одна проверка — её же зовёт восстановление копии (api/backup)."""
        patch = {}
        if "client_dns" in body:
            patch["client_dns"] = check_client_dns(body["client_dns"])
        if "panel_dns" in body:
            patch["panel_dns"] = check_flag(body["panel_dns"])
        if "panel_dns_enc" in body:
            patch["panel_dns_enc"] = check_dns_enc(body["panel_dns_enc"])
        return patch

    def _dns_names(self, st: dict, patch: dict) -> None:
        """Новые «Серверы DNS» вместе с тем, что уже сохранено: без «DNS на сервере» нужны цифры (check_dns_pair); адрес самого DNS на
        сервере — отказ (спрашивал бы сам себя), адрес имени не нашёлся — тоже: программа DNS берёт его готовым (Engine.dns_servers).
        Имена, которые уже стоят, не ищутся: другое поле сохраняется и без интернета."""
        old = st.get("settings") or {}
        if all(patch.get(k, old.get(k)) == old.get(k) for k in ("client_dns", "panel_dns")):
            return
        cur = {**old, **patch}
        check_dns_pair(cur)
        dns = cur.get("client_dns") or []
        have = set(old.get("client_dns") or [])
        names = dnsaddr.names(e for e in dns if e not in have)
        found = getattr(self.e, "dns_lookup", lambda n, fresh=False: {x: "?" for x in n})(names, fresh=True) if names else {}
        lost = next((n for n in names if not found.get(n)), None)
        if lost:
            raise UserError(Msg("srv.dns_name", value=lost))
        if cur.get("panel_dns"):
            # выключен — на этом адресе может отвечать своя программа DNS владельца сервера: её и впишут клиентам
            mine = set(getattr(self.e, "dns_own_addrs", lambda: ())())
            hit = next((e for e in dns if (dnsaddr.address(e) or found.get(dnsaddr.host(e))) in mine), None)
            if hit:
                raise UserError(Msg("err.rule_dns_self", value=dnsaddr.bare(hit)))

    def _tidy(self, st: dict, proto: str) -> None:
        """После записи полей протокола (внутри Store.mutate): пустое — прочь (нет записи — умолчание), DNS на сервере
        без записанного шифрования — с тем, с которым он работает, свой адрес клиента, которого больше нет ни у одного
        протокола, — снят, убранный исходящий адрес — места на основной (srcaddr.normalize)."""
        sec = protos.edit(st, proto)
        # DNS на сервере включили без выбора шифрования («Применить для …» шлёт только panel_dns): записать то, с которым
        # он работает (DoH по умолчанию), — без записи Store._upgrade при следующем запуске принял бы его за включённый до
        # 1.16.0 и поставил «Без шифрования». DNS — общий, в settings
        dns = st.setdefault("settings", {})
        if dns.get("panel_dns") and "panel_dns_enc" not in dns:
            dns["panel_dns_enc"] = dns_encrypt(dns)
        for k in ("extra_hosts", "out_hosts", "out_main", "shaping"):
            if not sec.get(k):
                sec.pop(k, None)
        if sec.get("accept") == dict.fromkeys(protos.ACCEPT_KEYS, True):
            sec.pop("accept", None)                # обе галочки — как без записи (вход SOCKS5, Р27)
        # адрес, которого больше нет среди выбора, у клиента снимается: он снова «как у всех»
        keep = set(self.all_host_choices(st))
        st["chost"] = {k: v for k, v in (st.get("chost") or {}).items() if v in keep}
        inaddr.tidy(st)
        # убранный исходящий адрес: где он стоял — основной; новый основной — «просто Напрямую» (переезд)
        srcaddr.normalize(st)

    def proto_ports(self) -> list[int]:
        """Порты серверов всех протоколов — и выключенных (с диска): их не берёт порт обратного выхода (этап 3.1, часть 6а; одна
        проверка — wginput.port_problem, обратно — wginput.EXIT_PORTS)."""
        from . import wginput
        out = []
        try:
            out.append(self.load(self._alive(server_of(self.e.target)), names=False)[0].port)
        except Exception:  # noqa: BLE001 — сервера нет или он выключен: его порт — в awg_held_ports
            pass
        try:
            out.append((wginput.read_conf() or awgserver.ServerConf()).port)
        except Exception:  # noqa: BLE001
            pass
        out += [self._socks_port(), *system.awg_held_ports()]
        return [int(p) for p in out if p]

    def _socks_port(self) -> int | None:
        """Порт входа SOCKS5 (из его файла — и у выключенного: включат, и он откроет порт снова) — его не берёт порт AmneziaWG и
        WireGuard (одна проверка порта на все протоколы; этап 2.4, часть 4в). Нет входа или демо — None."""
        from . import socksbox
        if getattr(self.e.target, "kind", None) not in ("router", "host"):
            return None
        try:
            sc = socksbox.read_conf()
        except Exception:  # noqa: BLE001
            return None
        return sc.port if sc is not None and sc.port else None

    def _other_nets(self, proto: str) -> list:
        """Подсети клиентов серверов других протоколов (с диска, и у выключенного): адрес машины внутри любой из них —
        ошибка у поля, как внутри своей (А5)."""
        return [n for _, n in self._other_nets_of(proto)]

    def _other_nets_of(self, proto: str) -> list:
        """То же парами (протокол, подсеть): ошибка «пересекается с подсетью клиентов {proto}» называет того, с кем
        пересеклось."""
        from . import wginput
        t = self.e.target
        out = []
        for p in protos.PROTOS:
            if p == proto:
                continue
            n = None
            if p == "wg":
                n = wginput.target_subnet(t)
            elif p == "socks":
                from . import socksbox
                n = socksbox.target_subnet(t)
            elif p == "awg":
                try:
                    n = str(self.load(self._target())[0].network.network)
                except Exception:  # noqa: BLE001 — не прочитался: проверит его собственное сохранение
                    n = None
                # и подсеть «последнего рабочего» выключенного (часть 1г): к ней вернёт неудачное включение
                for h in system.awg_held_nets():
                    if h != n:
                        out.append((p, ipaddress.ip_network(h, strict=False)))
            if n:
                out.append((p, ipaddress.ip_network(n, strict=False)))
        return out

    def update_server(self, body: dict, ask_only: bool = False) -> dict:
        """Сохраняет настройки. Возвращает {restarted, server_side_changed, host_changed}. awg_on — выключатель AmneziaWG
        (этап 2.3, часть 1б; Р3, С7): выключили — его вход или служба остановлены до ответа; включили — запустит проход.
        Выключенному (и выключаемому этим же сохранением) порт, подсеть и параметры маскировки — с теми же проверками, что у
        включённого, но только на диск (часть 1г, «дорогой вариант» владельца 2026-12-07 08:38): включение станет
        «перезапуском с новыми настройками» с проверкой и возвратом (system.awg_switch_on_*), «последний рабочий» конфиг —
        в записи выключателя (awg_off_note); pending — в ответе. Контейнер, остановленный командой Docker при включённом
        выключателе (AwgOff.hand), — отказ у поля: его запускает человек, и с новым портом он не подключился бы."""
        with self.e.lock:
            t = self._target()
            sc, rows = self.load(t)
            old = sc.params()
            restart = False
            cur0 = self.e.store.snapshot()
            awg_on = check_flag(body["awg_on"]) if "awg_on" in body else self.e.awg_on(cur0)
            off = isinstance(t, system.AwgOff) or not awg_on
            # остановлен командой Docker или удалён, а выключатель «включён»; файлов нет совсем — и у выключенного менять нечего
            gone = isinstance(t, system.AwgOff) and t.missing
            hand = gone and not t.exists or awg_on and isinstance(t, system.AwgOff) and t.hand
            # не запускается (порт занят, Ш3.10): новые порт, подсеть или маскировка — как раз то, чем это лечат
            down = awg_on and isinstance(t, system.AwgOff) and t.down is not None

            def refuse(field: str) -> UserError:
                return UserError(Msg("srv.awg_gone" if gone else "srv.awg_hand_change", field=field))
            kind = getattr(t, "base_kind", t.kind)       # выключенный — тем, чем он был бы включённым
            # клиентские настройки панели
            settings_patch = {}
            if "public_host" in body:
                h = check_public_host(body["public_host"])
                # пусто или то же, что PUBLIC_HOST в .env, — своей настройки нет: адрес берётся из .env
                settings_patch["public_host"] = None if not h or h.lower() == config.PUBLIC_HOST.lower() else h
            cur = self.e.store.snapshot()
            # поля, свои у каждого протокола (С10): та же проверка, что у WireGuard (_section_patch); DNS — общий (_dns_patch)
            settings_patch.update(self._section_patch("awg", body, cur))
            settings_patch.update(self._dns_patch(body))
            self._dns_names(cur, settings_patch)
            if "out_hosts" in body or "extra_hosts" in body or body.get("address"):
                self._not_clients_net(sc, body, settings_patch, cur, others=self._other_nets("awg"))
            # браузер 1.25.0 сначала спрашивает (confirm: false), потом сохраняет (confirm: true); прежний — сохраняет
            # сразу. Спрашивает после проверки полей: ошибка в DNS — у поля, а не после «Да»
            if body.get("confirm") is False:
                ask = {}
                if "out_hosts" in body or "out_main" in body or "extra_hosts" in body:
                    ask.update(self._addr_changes(cur, settings_patch, "awg") or {})
                ask.update(self._dns_enc_ask(cur, settings_patch) or {})
                if ask:
                    return {"confirm": ask}
            if ask_only:
                return {}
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
                    if hand:
                        raise refuse("params")
                    restart = not off                   # выключенному — на диск, применит включение (часть 1г)
                elif not off and sc.params() != old:
                    # только клиентские — на ходу; но сервера нет (не запустился с прежними) — на ходу менять нечего: запустить с
                    # новыми, иначе вкладка, где это лечится, отказывала и возвращала негодные (Я6а.01)
                    restart = not t.is_up()
            raw = sc.port if body.get("port") is None else body["port"]      # пустой и 0 — ошибка, а не «сохранено» (Ч6.33)
            # 1.5 и true int() молча делал портом 1: только целое число или строка из цифр ASCII («²» и «①» — тоже
            # «цифры» для isdigit, а int() на них падал внутренней ошибкой, Л4.03; как у validate_params)
            if isinstance(raw, bool) or not (isinstance(raw, int) or (isinstance(raw, str) and raw.strip().isascii()
                                                                    and raw.strip().isdigit())):
                raise UserError(Msg("srv.bad_port"))
            port = int(raw)
            new_port = None
            if port != sc.port:
                if hand:
                    raise refuse("port")
                # одна проверка порта на все протоколы (Р6, wginput.port_problem): 1–65535, не порт DNS, не порт сервера
                # другого протокола (Docker не опубликовал бы второй раз тот же порт) и не занятый на хосте программой или
                # опубликованным портом Docker — ошибка у поля, а не «сервер не запустился» после перезапуска; у выключенного —
                # та же (часть 1г): включение с ним — тот же запуск
                from . import wginput
                wsc = wginput.read_conf() if getattr(self.e.target, "kind", None) in ("router", "host") else None
                bad = wginput.port_problem(port, sc.port, others=[wsc.port if wsc else None, self._socks_port()], proto="awg")
                if bad:
                    raise UserError(bad)
                if not off:
                    new_port = (sc.port, port)
                    restart = True
                sc.set("ListenPort", str(port))
            drop_nat = None
            if body.get("address") and not self._same_subnet(body["address"], sc):
                if sc.peers:
                    raise UserError(Msg("srv.subnet_locked"))
                if hand:
                    raise refuse("address")
                if not self.subnet_follows_conf(t):
                    raise UserError(Msg("srv.subnet_container"))
                # одна проверка на все подсети (С8, _subnet_ok): подсеть AmneziaWG не наезжает на подсеть WireGuard (и
                # выключенного: включат — пересеклись бы) — протокол клиента в маршрутизаторе определяется по подсети, а
                # ответы ушли бы не тому серверу; и не на сеть связи маршрутизатора
                i = ipaddress.ip_interface(self._subnet_ok(body["address"], "awg"))
                old_net = str(sc.network.network) if sc.network else None
                sc.set_network(self._server_address(i, sc))
                # NAT на хосте задан в PostUp для подсети: без замены клиенты новой подсети
                # остались бы без интернета. У выключенного служба стоит — её NAT убрал PostDown при остановке, убирать нечего
                if kind == "host" and old_net and old_net != str(i.network) and \
                        awgserver.retarget_nat(sc, old_net, str(i.network)) and not off:
                    drop_nat = old_net
                restart = not off
            host_before = self.client_host(self.e.store.snapshot())
            dns_before = profile_dns(self.e.store.snapshot()["settings"], sc, self._dns_live())
            if settings_patch:
                def apply(st):
                    st["settings"].update(settings_patch)
                    if st["settings"].get("public_host") is None:
                        st["settings"].pop("public_host", None)
                    self._tidy(st, "awg")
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
            last_text = t.read_file(t.conf_path)
            changed_conf = t.exists and not awgserver.same_file(sc.render(), last_text)        # файлов нет (Ч2а2.01) — писать некуда
            turn = "awg_on" in body and awg_on != self.e.awg_on(self.e.store.snapshot())
            if turn and not awg_on and changed_conf:
                # выключают этим же сохранением (часть 1г): сначала выключить — новое ложится на диск уже выключенному, а
                # «последний рабочий» — конфиг, с которым он работал; дальше пишется в его файлы (у своего контейнера PID —
                # уже остановленного процесса)
                self._awg_turn(t, False)
                turn = False
                t = self._off_target(t)
            pending = False
            if changed_conf and off:
                # выключен: только на диск; включение — «перезапуск с новыми настройками» с проверкой и возвратом. Текст
                # файла бывает другим и без правок (конфиг приложения AmneziaVPN): «новое» — только другой раздел [Interface]
                srv_changed = not sc.same_interface(awgserver.parse(last_text or ""))
                if srv_changed and down:
                    # тем же путём, что правки выключенного: запись выключателя — и следующий проход включит его с ними, пересоздав
                    # контейнер под новый порт (system.awg_switch_on_container); не выйдет — вернёт прежние
                    system.awg_switch_off_container(t.name)
                if srv_changed:
                    system.awg_off_note(last_text)
                self._write(t, sc, None)
                if srv_changed and down:
                    restart = True
                    self.e.trigger()
                elif srv_changed:
                    pending = True
                    self.e.event("info", Msg("ev.awg_off_saved"))
            elif changed_conf:
                self._write(t, sc, None, restart=restart, port=new_port)
                if drop_nat:
                    t.native(["sh", "-c", awgserver.drop_nat_cmd(drop_nat)], check=False, timeout=30)
                self.e.event("info" if not restart else "warn",
                             Msg("ev.server_restarted" if restart else "ev.server_updated"))
            if turn:
                self._awg_turn(t, awg_on)
            st_now = self.e.store.snapshot()
            return {"restarted": restart and changed_conf,
                    "server_side_changed": awgserver.server_side_changed(old, sc.params()),
                    "host_changed": host_changed, "dns_changed": dns_changed,
                    "awg_on": self.e.awg_on(st_now), "all_off": not any(protos.is_on(st_now, p) for p in protos.PROTOS),
                    **({"pending": True} if pending else {}), **({"reconnect": True} if reconnect else {})}

    def _off_target(self, t: system.Target) -> system.Target:
        """Сервер AmneziaWG, выключенный этим сохранением, — его файлы (system.AwgOff), как у выключенного в проходе. Демо и
        уже выключенный — как есть."""
        if config.DRY_RUN or isinstance(t, system.AwgOff):
            return t
        if t.kind == "host":
            return system.awg_off_host(self.e.target)
        return system.awg_off_container(t.name)

    def _awg_turn(self, t: system.Target, on: bool) -> None:
        """Выключатель AmneziaWG (С7): запись — сразу. Выключили — вход или служба останавливаются до ответа (как у WireGuard:
        system.awg_switch_off_*; не вышло — ошибка у выключателя, следующий проход попробует снова, а его клиентов правила
        следующего прохода уже не пропускают). Включили — запустит проход (discover — вход с воротами; хост — служба после
        правил с awg0): сервер — только после правил."""
        def turn(s):
            protos.edit(s, "awg")[protos.switch_key("awg")] = on
        self.e.store.mutate(turn)
        if on or config.DRY_RUN:
            self.e.trigger()
            return
        try:
            if isinstance(t, system.AwgOff) and not t.hand and t.down is None:
                stopped = False                         # уже стоит (включили и сразу выключили до прохода)
            elif isinstance(t, system.AwgOff):
                # остановлен командой Docker (часть 1г) или не запускается: запись выключателя — сразу, до ответа (правки на стороне сервера
                # этим же сохранением ей нужны: «последний рабочий» конфиг)
                system.awg_switch_off_container(t.name)
                stopped = False
            elif t.kind == "host":
                stopped = system.awg_switch_off_host(self.e.target)
            else:
                stopped = system.awg_switch_off_container(t.name)
        except Exception as e:  # noqa: BLE001
            log.warning("AmneziaWG: can't switch it off: %s", e)
            self.e.trigger()
            raise UserError(Msg("ev.awg_off_failed", error=msg_of(e))) from None
        if stopped:
            self.e.event("info", Msg("ev.awg_off_host" if t.kind == "host" else "ev.awg_off"))
        self.e.trigger()

    @staticmethod
    def _not_clients_net(sc, body: dict, patch: dict, cur: dict, proto: str = "awg", others=()) -> None:
        """Дополнительный исходящий или входящий IP из сети клиентов (или адрес самого сервера в ней) — ошибка у поля:
        панель добавила бы его в систему, и клиент с этим адресом остался бы без интернета (проверка 1.25.0, А5). Сети —
        своя (sc, новая из body.address) и других протоколов (others); адреса — машины, всех протоколов: у proto — из
        patch, у остальных — записанные (С10: в систему идут адреса всех списков)."""
        nets = [sc.network.network] if getattr(sc, "network", None) else []
        if body.get("address"):
            try:
                nets.append(ipaddress.ip_interface(str(body["address"])).network)
            except ValueError:
                pass                              # неверную подсеть разберёт её собственная проверка ниже
        nets += list(others)
        for p in protos.PROTOS:
            mine = patch if p == proto else {}
            s = protos.section(cur, p)
            for key, ips in (("srv.out_in_clients", mine.get("out_hosts", srcaddr.out_hosts_of(cur, p))),
                             ("srv.in_in_clients", mine.get("extra_hosts", s.get("extra_hosts") or []))):
                for a in ips:
                    ip = srcaddr.ipv4(a) if isinstance(a, str) else None
                    n = next((n for n in nets if ip and n.version == 4 and ipaddress.IPv4Address(ip) in n), None)
                    if n is not None:
                        raise UserError(Msg(key, value=a, net=str(n)))

    def _dns_enc_ask(self, st: dict, patch: dict) -> dict | None:
        """«DNS на сервере» с DoH или DoT, а адрес сервера DNS шифрования не умеет (DNS страны или провайдера: DNSPod,
        Shecan), но без него отвечает — спросить до сохранения (Л2.05): иначе DNS на сервере не получал ни одного ответа.
        Вопрос, а не отказ: шифрованный DNS бывает заблокирован, и честный адрес тогда тоже «не отвечает». Спрашивается,
        только когда что-то из этого меняется (включили, другое шифрование, другие адреса). DNS — общий (settings).
        Запись с именем (#96) — своим способом; молчит — спросить всегда: без шифрования её не спрашивает никто.
        → {"dns_enc": [{"server", "mode", "cert": дело в сертификате}], "dns_rest": отвечает ли хоть один из остальных}."""
        old = st.get("settings") or {}
        new = {**old, **patch}
        mode, servers = dns_encrypt(new), client_dns(new)
        if not new.get("panel_dns") or not set(dns_modes(new)) - {"plain"}:
            return None
        if old.get("panel_dns") and dns_modes(old) == dns_modes(new) and client_dns(old) == servers:
            return None
        got = getattr(self.e, "dns_probe", lambda s, m: {})(servers, mode)
        bad = [{"server": dnsaddr.bare(s), "mode": x["mode"], "cert": x["cert"]} for s, x in got.items()
               if not x["enc"] and (x["plain"] or not dnsaddr.is_plain(s))]
        return {"dns_enc": bad, "dns_rest": any(x["enc"] for x in got.values())} if bad else None

    def _addr_changes(self, st: dict, patch: dict, proto: str = "awg") -> dict | None:
        """Что изменится от новых адресов протокола, — до сохранения (вопрос в полосе «Сохранить»): убранный с машины
        исходящий адрес (его нет больше ни в одном списке) — где он стоял (перейдёт на основной), смена основного — что на
        нём (переедет на новый: «Напрямую» клиентов этого протокола, Ч2б.03), убранный
        входящий — у каких клиентов он в конфиге (им нужен новый конфиг). None — спрашивать не о чем."""
        out = {}
        mine = set(srcaddr.out_hosts_of(st, proto))
        after = {**st, "settings": copy_settings(st, proto, patch)}
        if "out_hosts" in patch:
            gone = [a for a in srcaddr.out_hosts(st) if a not in srcaddr.out_hosts(after)]
            where = [m for a in gone for m in srcaddr.refs(st, a) if a != srcaddr.main(st)]
            if where:
                out["removed"] = where
        if "out_main" in patch and patch["out_main"] != srcaddr.main(st, proto) and \
                (not patch["out_main"] or patch["out_main"] in patch.get("out_hosts", mine)):
            # у выключенного протокола переезжать некому (у AmneziaWG — свои запросы панели и подключения выходов)
            moved = srcaddr.refs(st, srcaddr.main(st, proto) or srcaddr.SYSTEM, proto, getattr(self.e, "proto_of", None)) \
                if proto == "awg" or protos.is_on(st, proto) else []
            if moved:
                out["moved"] = moved
                sys_v4 = getattr(self.e, "system_v4", lambda: None)() or srcaddr.SYSTEM
                out["from"] = srcaddr.main(st, proto) or sys_v4
                out["to"] = patch["out_main"] or sys_v4
        if "extra_hosts" in patch:
            # по протоколу клиента (Ч5.01): адрес убрали у AmneziaWG, а у WireGuard он остался — у клиентов AmneziaWG он
            # сменится. Кого в списке движка нет (его сервер не прочитался) — по адресам всех протоколов, как раньше
            live = {c["public_key"]: c for c in getattr(self.e, "clients", None) or ()}
            kept = set(self.all_host_choices(after))
            was, will = set(self.host_choices(st, proto)), set(self.host_choices(after, proto))
            lost = []
            for pk, h in (st.get("chost") or {}).items():
                c = live.get(pk)
                if h in kept if c is None else (c.get("proto") or "awg") != proto or h not in was or h in will:
                    continue
                # имя — нынешнее, от движка (Ч5.02): в состоянии оно есть не у всех, и вместо него стояло начало ключа
                name = (c or {}).get("name") or (st["clients"].get(pk) or {}).get("name") or pk[:8]
                lost.append(Msg("ref.client", client=name))
            if lost:
                out["clients"] = lost
        return {k: (v[:8] if isinstance(v, list) else v) for k, v in out.items()} | \
            {f"{k}_n": len(v) for k, v in out.items() if isinstance(v, list)} if out else None

    def upgrade_masking(self, t: system.Target) -> None:
        """Один раз на сервер: старый I1 AmneziaVPN → новый DNS-ответ icloud.com; файл, который приложение, удаляя клиента, испортило бы (или
        уже испортило, awgserver.stale), — заново (Я6б.01). Клиенты и [Interface] в нём те же, поэтому работающему серверу говорить нечего, а
        лежащий с ним и поднимется."""
        with self.e.lock:
            sc, _ = self.load(t)
            srv = server_of(t)
            if awgserver.upgrade_i1(sc):
                self._write(t, sc)
                self.e.event("info", Msg("ev.cps_upgraded"))
            elif awgserver.stale(conf := srv.read_file(srv.conf_path), sc):
                self.keep_notes(srv, conf)
                if getattr(srv, "base_kind", srv.kind) == "host" and awgserver.drop_save_config(sc):
                    self.e.event("warn", Msg("ev.saveconfig_off"))
                srv.write_file(srv.conf_path, sc.render())

    def regenerate_params(self) -> dict[str, str]:
        """Новые параметры обфускации (не применяет — возвращает для формы). Контейнеру, поставленному не панелью, — только те, что в
        его файле уже есть: прежний AmneziaWG (1.5, 2.0) остальных не знает и с ними не запускается (Я6а.10). У своего контейнера и на
        хосте программы — панели, они знают все."""
        t = self._target()
        if getattr(t, "base_kind", t.kind) != "container" or "awgr-guard" in (t.read_file("/opt/amnezia/start.sh") or ""):
            return awgserver.generate_params(True)
        have = self.load(t)[0].params()
        return {k: v for k, v in awgserver.generate_params("HeaderProtectionKey" in have).items() if k in have}

    def _init_taken(self) -> tuple[list, list]:
        """Что новый сервер AmneziaWG не берёт: (порты, подсети) WireGuard и SOCKS5 (с диска — и у выключенных) и порт панели."""
        from . import wginput
        try:
            wg = (wginput.read_conf() or awgserver.ServerConf()).port
        except Exception:  # noqa: BLE001
            wg = None
        return [config.PANEL_PORT, wg, self._socks_port()], self._other_nets("awg")

    def init_host(self, port, subnet, auto: bool = False) -> None:
        """Новый сервер AmneziaWG на хосте. Форма «Создать сервер» (auto=False) — те же проверки порта и подсети, что у полей
        «Сервера» (Ч2а6.01: форма брала порт и подсеть работающего WireGuard, и его клиенты оставались без VPN); пустое или 0 —
        свободный порт, подсети нет в запросе — первая свободная. auto — сервер по AWG_INIT_PORT делает сам проход: занятое не
        отказ (он ронял бы каждый проход, и WireGuard с SOCKS5 остались бы без присмотра), а свободное рядом (и Ч6.13)."""
        from . import wginput
        with self.e.lock:
            t = self.e.target
            if not isinstance(t, system.HostTarget):
                raise UserError(Msg("srv.init_only_host"))
            if t.exists and not system.awg_absent(t):
                raise UserError(Msg("srv.already_exists"))
            ports, nets = self._init_taken()
            bad = wginput.port_problem(port, others=ports, proto="awg") if port else None
            if bad and not auto:
                raise UserError(bad)
            port = wginput.pick_port(avoid=ports) if bad or not port else int(port)
            try:
                net = self._subnet_ok(subnet, "awg") if subnet else None
            except UserError:
                if not auto:
                    raise
                net = None
            subnet = net or wginput.pick_subnet(None, [*nets, *self.e._wg_busy(t, self.e.store.snapshot())])
            # выключатель AmneziaWG «выключен» (новая установка — этап 2.5, часть 3б): сервер — его файлы, служба не запущена
            on = self.e.awg_on(self.e.store.snapshot())
            system.init_host_server(t, port, subnet, awgserver.generate_params(True), start=on)
            if not on:
                t.awg_off_srv = system.awg_off_host(t)      # этот же проход — уже как у выключенного (не «интерфейс пропал»)
            self.e.event("info", Msg("ev.server_created", port=port))
            self.e.trigger()


def _demo_keypair() -> tuple[str, str]:
    import base64
    import secrets
    return (base64.b64encode(secrets.token_bytes(32)).decode(),
            base64.b64encode(secrets.token_bytes(32)).decode())


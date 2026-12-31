"""DNS панели для клиентов. Только стандартная библиотека, без импорта панели.

Запускается панелью в сети сервера AWG (как туннели выходов и sniproxy.py):
    nsenter -t PID -n -- python3 dnsproxy.py /run/awgr/dns.json
Слушает UDP и TCP 53 на адресе сервера в туннеле. Клиенты получают этот адрес в строке DNS
своего конфига. Запрос клиента пересылается серверам DNS из настроек (рекурсией занимаются
они) — тем же путём, что и трафик этого клиента: сокет получает метку (fwmark) его основного
выхода, поэтому запрос уходит через туннель выхода, а ответ получен в стране выхода. Клиент,
который ходит напрямую, получает ответ, полученный напрямую с этого сервера; клиент с блоком —
отказ (REFUSED). На запрос адреса IPv6 (AAAA) — ответ «записей нет»: в туннеле только IPv4. На имя
use-application-dns.net — «нет такого имени» (NXDOMAIN) самим, никого не спрашивая: сигнал Firefox не включать свой DoH.

Ответы кэшируются отдельно для каждого пути (ответы CDN зависят от страны) на срок их TTL,
отдаются с уменьшенным TTL.

Общие серверы (upstreams) — до четырёх, по порядку: цифры спрашиваются способом encrypt, запись с именем
(«https://имя[:порт]/путь#адрес», «tls://имя[:порт]#адрес»; #96) — как вписана. Адрес после «#» — всегда: его находит панель или
вписал владелец; без него сервер не спрашивается (искать имя было бы не у кого, кроме этих же серверов).

Шифрование (настройка encrypt): «doh» — DNS поверх HTTPS (порт 443, RFC 8484), «dot» — поверх TLS
(порт 853, RFC 7858), «plain» — без шифрования. С шифрованием сертификат сервера проверяется (по имени
сервиса для известных адресов — KNOWN_NAMES — или по IP-адресу), открытый DNS вместо него не
используется: сервер не ответил — клиент получает SERVFAIL; запрос ко второму DNS из конфига перехватывается сюда же
(П5, 1.25.0).
TLS-соединения держатся открытыми (пул на пару «путь, сервер»), чтобы не делать рукопожатие на
каждый запрос. Без шифрования через выходы SOCKS5 запросы идут по TCP (UDP через прокси часто не
работает), иначе — UDP, а при обрезанном ответе — TCP.

Свой DNS правила по доменам (1.25.0) — записи: «77.88.8.8» — обычный DNS,
«tls://имя[:порт]» — DoT, «https://имя[:порт]/путь» — DoH. Как вписан, так и спрашивается (srv): шифрованный, который не
ответил, без шифрования не спрашивается; не ответила первая запись — спрашивается вторая. Адрес имени сервиса: на пути
«напрямую» с адреса системы его дописывает панель («tls://dns.google#8.8.8.8»: в сети сервера AWG системного резолвера
нет); на пути через выход и «Напрямую — адрес» панель его не ищет (её запрос ушёл бы с сервера мимо выхода, владелец
2026-11-26, или с адреса системы, проверка 1.25.0, А11) — адрес спрашивается тем же путём (_name_addr, кэш по TTL).

Путь у каждого сервера (1.27.0, #65, дорогой вариант — этап 2.3, часть 2в): у клиента, чей путь решают правила (у
«По умолчанию — Блокировать» — как правила вели бы трафик к самим серверам DNS), в пути — «each»: [[сервер, метка, tcp],
…] по порядку. Каждый сервер спрашивается своим путём, только серверы из списка (трафик к остальным правила блокируют);
следующий — только если не ответил предыдущий, как всегда. Временный блок у сервера панель сюда не кладёт: список кончается
перед ним (дальше — отказ, а не следующий сервер другим путём).

Молчащий сервер — в конец очереди только после проверки его самого (1.27.0, этап 2.3, часть 2д, вариант В владельца
2026-12-07, и у своего DNS правил): сервер не ответил на имя (нет соединения, TLS или ответа за срок; SERVFAIL — ответ) —
в фоне контрольный «. NS» к нему одному на новом соединении, тем же путём и тем же способом (_server_check). Не ответил —
в конец очереди этого пути, пока проверка (раз в SERVER_RECHECK) или имя не получит от него ответ; ответил — порядок
прежний: одно медленное имя очередь не трогает (следующая его проверка — не раньше CHECK_AGAIN). Молчат все — порядок как
вписан.

Один клиент — не все (1.27.0, решения Ч): у одного сервера на одном пути — не больше PER_CLIENT имён одного клиента сразу,
остальные его имена ждут, а места раздаются по клиентам (Seats); очередь к серверу дольше QUEUE_WAIT — имя идёт к следующему
(Busy, forward): это ещё не «сервер молчит».

Правила по доменам (с 1.21.0, настройка dom). Имя из правила по доменам политики клиента
разбирается через выход этого правила, а не через основной: соединение с сайтом уйдёт в этот
выход (sniproxy.py), и адрес нужен оттуда — не подменённый по дороге и рядом с выходом (CDN).
Правило «Блокировать» — обычным путём клиента; выход правила, который сейчас в блоке (подключается, лежит с резервом
«Блокировать», лимит), — отказ: мимо выхода имена не уходят (владелец 2026-12-16, Ч6.23).

SIGHUP — перечитать настройки. Счётчики — в файл stats раз в 15 секунд; пульс — файл beat раз в секунду (по его свежести
панель видит, что процесс не завис).
"""
from __future__ import annotations

import signal

if __name__ == "__main__":
    # SIGHUP (новые настройки) может прийти, пока процесс ещё загружается: по умолчанию сигнал завершил бы его, и DNS на
    # сервере молчал бы до следующей попытки панели. До цикла событий он только запоминается, main делает load (как
    # EARLY_HUP у sniproxy.py)
    _EARLY_HUP: list = []
    signal.signal(signal.SIGHUP, lambda *_: _EARLY_HUP.append(1))

import asyncio
import collections
import contextvars
import functools
import ipaddress
import json
import os
import resource
import secrets
import socket
import ssl
import struct
import sys
import time

try:                                    # в панели и тестах — пакет app, у запущенного файла — файлы рядом
    from . import behind, dohttp
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import behind  # type: ignore[no-redef]  # noqa: E402
    import dohttp  # type: ignore[no-redef]  # noqa: E402

SO_MARK = 36
PORT = 53
UDP_TIMEOUT = 2.0           # ждём ответа сервера по UDP, потом следующий сервер
TCP_TIMEOUT = 5.0
CLIENT_TCP_IDLE = 10.0      # соединение клиента по TCP без новых запросов дольше — закрываем
CLIENT_TCP_MAX = 32         # открытых соединений по TCP с одного адреса клиента
CACHE_MAX = 20000           # записей в кэше; старые вытесняются
CACHE_BYTES = 16 * 1024 * 1024   # и не больше 16 МБ ответов: по TCP ответ до 64 КБ, 20 000 таких — больше гигабайта
TTL_MAX = 3600              # дольше часа не храним, даже если TTL больше
NEG_TTL_MAX = 300           # «нет такого имени» / «нет записей» — не дольше 5 минут
NEG_TTL_DEFAULT = 30        # если в ответе нет SOA
STATS_EVERY = 15
MAX_INFLIGHT = 512          # одновременных запросов к серверам; больше — отказ (SERVFAIL)
# Один клиент — не все (Ч1а.05): имена, над которыми сервер DNS думает секунды (обратные имена у торрента и сканера, домены с
# молчащими серверами), одного клиента занимали все соединения пути, и без имён оставались остальные. У адреса клиента —
# столько имён у одного сервера сразу (это половина соединений пути, POOL_SIZE; при ответе за 50 мс — 160 новых имён в секунду:
# хватает и роутеру с целым домом за ним) и ещё столько ждёт места (Seats); сверх — отказ (SERVFAIL) только ему, если имена
# стоят, а не идут (_full)
PER_CLIENT = 8
PER_CLIENT_WAIT = 64
JOIN_MAX = 1024             # клиентов, которые ждут один и тот же запрос в пути (Д1, Е3); больше — отказ (SERVFAIL)
JOIN_ALL = 8192             # и всех таких ждущих вместе: MAX_INFLIGHT разных «мёртвых» имён по JOIN_MAX — гигабайты
# с: повтор запроса, а тот всё ещё ждёт шифрованный DNS дольше, — одна вторая попытка того же запроса на новом соединении,
# мимо пула (Ж1 проверки Ж; _hedge). До Д1 повтор шёл к серверу своим запросом и выручал потерянный ответ (сервер с
# потерями, «мигающая» блокировка); с объединением повтор ждал срока первого — 6–15 с вместо 1–4.
HEDGE_AFTER = 1.5
# вторых попыток одновременно на путь: в начале настоящей блокировки каждая ждёт до конца первого запроса (10–20 с)
# соединением к заблокированному серверу и держит ~0,35 МБ (1000 устройств, 100 новых имён в секунду: без предела память
# 40 → 84 МБ, при 32 — +12 МБ, при 8 — +3 МБ); на пути с потерями их одновременно единицы
HEDGE_MAX = 8
# «Серверы DNS не отвечают напрямую» на вкладке «Сервер» решает проверка пути (П31 полной проверки 1.25.0), а не одно имя
# без ответа: так бывает и у одного имени, которое резолвер разбирает дольше срока (у домена молчат его серверы имён), и
# у одного потерянного пакета UDP. После имени без ответа серверы проверяются контрольным запросом (check_query) в фоне:
# ответил хоть один сервер — путь в порядке; не ответил никто — «не отвечают». Пока проверка не прошла, имена без ответа
# только продлевают это «не отвечают» на DIRECT_RETRY, новой проверки не начинают. Только «напрямую» — и с адреса
# системы (метка 0), и «Напрямую — адрес» (1.25.0, метки адресов из cfg addr_marks): у каждого пути своё «не отвечает»
# и своя проверка. Запасного DNS для «Напрямую» больше нет (1.27.0, решение владельца 2026-12-05): у правил страны —
# свой DNS, за границей он не нужен; имя без ответа — SERVFAIL, как через выход.
DIRECT_RETRY = 120.0

DOT_PORT, DOH_PORT = 853, 443
ENC_TIMEOUT = 5.0           # соединение и ответ по DoT/DoH
# с: имя ждёт соединения к серверу дольше, а в очереди есть следующий — к следующему (Ч1а.06, ответ владельца Б 2026-12-16):
# перегруженный или медленный первый держал все имена в очереди к себе до срока, хотя второй отвечал сразу. Это не «сервер
# молчит»: ни проверки, ни «в конец очереди». Последний ждёт без предела
QUEUE_WAIT = 0.5
# с: столько имя ждёт места у последнего сервера; дольше его уже не ждёт и само устройство
TURN_WAIT = ENC_TIMEOUT * 2
# с: ответ позже — для устройства его не было (оно уже спросило снова); доля таких имён и имён без ответа за BAD_MINUTES
# минут — строка на «Сервере» (Ч1а.09)
LATE = 2.0
BAD_MINUTES = 10
# Время ответа каждого общего сервера на «Сервере» (#96) — середина (медиана) последних TIMES ответов настоящим именам за TIMES_AGE с на
# пути, которым идёт больше всего имён. Кого имена не спрашивали дольше ASK_AFTER (второй и следующие, пока первый отвечает),
# программа спрашивает сама — только пока вкладка открыта: панель трогает файл watch, свежий — не старше WATCH_FRESH
TIMES, TIMES_AGE, ASK_AFTER, WATCH_FRESH = 31, 600.0, 15.0, 20.0
# с: проверка пути целиком. Контрольный запрос идёт каждому серверу сразу, на своём новом соединении: соединение, TLS и
# ответ из кэша резолвера — 3–4 пути туда и обратно (из России до Cloudflare ~0,5 с, при задержке 600 мс — ~2,5 с);
# обычный DNS — две попытки по UDP_TIMEOUT (один потерянный пакет проверки — ещё не «не отвечают»). Больше ENC_TIMEOUT
# не нужно: столько ждёт ответа и обычное имя, а замёрзший после рукопожатия DoH дольше не станет ответом.
CHECK_TIMEOUT = ENC_TIMEOUT
# Молчащий сервер DNS (этап 2.3, часть 2д; вариант В владельца 2026-12-07 20:35 — и у своего DNS правил). Первый из
# «Серверов DNS» молчит, второй отвечает: раньше каждое новое имя ждало первого до 10 с (20 имён в секунду — 12–15 % без
# ответа у Windows, стенд части 2г), а запись своего DNS правила уходила в конец на минуту после любого имени без ответа
# (и одно медленное имя её сдвигало). Теперь сервер, не ответивший на имя, проверяется сам (_server_check): не ответил
# проверке — в конец очереди этого пути; ответил — порядок прежний.
# с: проверка одного сервера на одном пути — не чаще (сколько бы имён ни ждали); пока он в конце очереди — так часто
# проверяется снова (при именах на этом пути): выбранный первым сервер (фильтр рекламы, DNS страны) возвращается быстро
SERVER_RECHECK = 30.0
# с: сервер на месте, его прошлая проверка прошла — следующая не раньше. Не SERVER_RECHECK: сервер может замолчать сразу
# после пройденной проверки (её начало медленное имя), и с 30 с имена ждали бы его до полуминуты — стенд части 2д (R10: свой
# DNS правила замолчал через 1,5 с после проверки — каждое имя 30 с ждало его по 5 с). Поток медленных имён — проверка раз в
# столько (одно соединение)
CHECK_AGAIN = 5.0
# с: имя ждёт ответа шифрованного сервера дольше — его проверка начинается, не дожидаясь срока имени (5–10 с): окно, в
# котором новые имена ещё ждут молчащий сервер, короче. None — проверка только после срока имени
CHECK_EARLY = HEDGE_AFTER
# с: сервер в конце очереди, которого не проверяли так долго (на его пути больше нет имён), в счётчики не идёт: строка на
# «Сервере» — только о путях, которыми сейчас спрашивают
LAST_FRESH = 300.0
# с: сервер отвечал другим именам этого пути не раньше — отказ (REFUSED) имени — это о самом имени (_refuses, Ю2.09)
REFUSE_FRESH = 300.0
DOH_BODY_MAX = 65535        # ответ DNS не длиннее (как у HTTP/2 и HTTP/3 в dohttp.py)
# открытых TLS-соединений на пару «путь, сервер» (открываются по нужде). По одному запросу на соединение, поэтому DNS на
# сервере успевает к одному серверу около POOL_SIZE / задержку новых имён в секунду; выше — очередь: имена отвечает вторая
# попытка, когда устройство повторит (Windows — через 2 с, Android — через 5 с), а при MAX_INFLIGHT — отказ (стенды этапа
# 2.3, часть 2г: с 4 соединениями из России к Quad9 по DoH уже 50 новых имён в секунду — каждое за 2,5 с и треть
# процессора 1 vCPU, 100 — почти половина без ответа; с 16 — 0,13 с, все с ответом)
POOL_SIZE = 16
# с: имена клиента держат место «подолгу» — в среднем дольше (у последних его имён): им не достаётся последняя четверть мест
# (Seats), и соединение для обычного имени есть сразу, сколько бы клиентов ни шумело (Ч1а.05)
SLOW_HOLD = 1.5
# обычный DNS: запросов к одному серверу сразу. Не MAX_INFLIGHT, общий на всю программу: замолчал первый сервер — и при 200–300 именах
# в секунду все места ждали его, а остальные имена получали отказ (Ю2.07). 128 — это 500 имён в секунду у сервера за 250 мс пути
PLAIN_SEATS = 128
H3_SEATS = 8                # запросов HTTP/3 к одному серверу сразу — столько потоков у dohttp.run_h3
# байт: очередь приёма сокета UDP (Ч1а.07). Своя системы (около 200 вопросов) под всплеском на одном ядре переполнялась за
# 0,3 с, и ядро выбрасывало вопросы до программы. Ядро удваивает: 1 МБ — около 1100 вопросов, 3–4 с; больше — нельзя: при
# постоянной перегрузке очередь росла бы до десятка секунд, и поздно отвечали бы всем
UDP_RCVBUF = 512 * 1024
POOL_IDLE = 50.0            # дольше без запросов — соединение закрываем (серверы сами закрывают через ~60 с)
# Имя сервиса для известных адресов: с ним проверяется сертификат и его ждёт заголовок Host у DoH
# (Google по голому IP DoH может не отвечать). Остальные адреса проверяются по IP в сертификате.
KNOWN_NAMES = {"1.1.1.1": "cloudflare-dns.com", "1.0.0.1": "cloudflare-dns.com",
               "8.8.8.8": "dns.google", "8.8.4.4": "dns.google",
               "9.9.9.9": "dns.quad9.net", "149.112.112.112": "dns.quad9.net"}

T_OPT, T_SOA, T_A, T_AAAA, T_NS = 41, 6, 1, 28, 2
T_SVCB, T_HTTPS = 64, 65   # записи SVCB и HTTPS: в HTTPS браузер берёт ключи ECH
# Сигнал сети для Firefox (этап 2.4, часть 2г; дополнение владельца 2026-12-10 17:51): на это имя DNS сети отвечает «нет
# такого имени» — и Firefox, у которого DoH включён по умолчанию, его не включает (support.mozilla.org, «Canary domain -
# use-application-dns.net»): его имена идут сюда, по путям и правилам панели. Включённый человеком DoH так не выключить
CANARY = "use-application-dns.net."
RC_SERVFAIL, RC_NXDOMAIN, RC_REFUSED = 2, 3, 5

# Запрос идёт в проверке пути (П31): на своём новом соединении, мимо очереди пула (соединения пула могут быть заняты
# медленными именами), обычный DNS — второй попыткой, обрезанный ответ (TC) — уже ответ. Задаётся в задаче проверки:
# подмены _enc/_udp в тестах этим не задеты.
_CHECKING: contextvars.ContextVar = contextvars.ContextVar("awgr_dns_check", default=False)
# Запрос — на своём новом соединении DoT/DoH, мимо пула и его очереди: вторая попытка (Ж1) не должна ждать соединения,
# которое держит сам первый запрос или «мёртвое» имя. Задаётся в задаче второй попытки (_hedge).
_FRESH: contextvars.ContextVar = contextvars.ContextVar("awgr_dns_fresh", default=False)
# После этого сервера есть кого спросить: соединения к нему ждать не дольше QUEUE_WAIT (Busy). Ставит forward.
_HURRY: contextvars.ContextVar = contextvars.ContextVar("awgr_dns_hurry", default=False)
# Запрос — ради времени ответа на «Сервере» (_times_ask): не ответил — ни последней ошибки, ни проверки сервера: имён не касается
_TIMING: contextvars.ContextVar = contextvars.ContextVar("awgr_dns_timing", default=False)
# Запрос (Asking), для которого спрашиваются серверы: места у них раздаются по клиентам (Seats). Ставит _lookup.
_REC: contextvars.ContextVar = contextvars.ContextVar("awgr_dns_rec", default=None)
# Список одного запроса (_ask): пул отмечает в нём, что открыл ради него соединение, — рукопожатие не время ответа (Ю2.12)
_OPENED: contextvars.ContextVar = contextvars.ContextVar("awgr_dns_opened", default=None)


class Busy(Exception):
    """Места у сервера заняты дольше, чем стоит ждать: в очереди есть следующий (QUEUE_WAIT). Не ошибка сервера."""


def check_query() -> bytes:
    """Контрольный запрос проверки пути: «. NS» с флагом рекурсии. Корень любой резолвер держит в кэше и отвечает на него
    сразу, даже когда какое-то имя он разбирает долго (у домена не отвечают его серверы имён)."""
    return struct.pack("!6H", secrets.randbelow(65536), 0x0100, 1, 0, 0, 0) + b"\x00" + struct.pack("!HH", T_NS, 1)


def _busy(task) -> bool:
    """Задача (проверка, проба) ещё идёт."""
    return task is not None and not task.done()


# ---------------------------------------------------------------- разбор DNS
_SRV: dict[str, tuple] = {}
NAME_TTL_MIN, NAME_TTL_MAX = 60, 3600      # с: адрес имени сервиса DNS держится по TTL ответа в этих пределах
NAME_FAIL = 60                             # с: не нашёлся — столько не спрашиваем снова
NAMES_MAX = 256


def srv(entry: str) -> tuple:
    """Запись сервера DNS → (способ, адрес, имя для TLS, порт, путь DoH). «77.88.8.8» — обычный DNS;
    «tls://имя[:порт][#адрес]» — DoT, «https://имя[:порт]/путь[#адрес]» — DoH. Адрес — IPv4 из записи или после «#»
    (имя разобрала панель); нет его — None: такой сервер не спрашивается. Имя для TLS у адреса без имени — известное
    имя сервиса (KNOWN_NAMES) или сам адрес. У общего сервера цифрами способ — cfg encrypt (Proxy._mode)."""
    hit = _SRV.get(entry)
    if hit:
        return hit
    if "://" not in entry:
        out = ("plain", entry, None, PORT, "")
    else:
        scheme, rest = entry.split("://", 1)
        rest, _, ip = rest.partition("#")
        mode = {"https": "doh", "h3": "doh3"}.get(scheme.lower(), "dot")      # h3:// — DoH только по HTTP/3
        hostport, sl, path = rest.partition("/") if mode != "dot" else (rest, "", "")
        host, _, port = hostport.partition(":")
        port = int(port) if port.isdigit() else (DOT_PORT if mode == "dot" else DOH_PORT)
        try:
            ipaddress.IPv4Address(host)
            ip, name = host, KNOWN_NAMES.get(host, host)
        except ValueError:
            name = host
        out = (mode, ip or None, name, port, (sl + path) or "/dns-query")
    if len(_SRV) > 256:
        _SRV.clear()
    _SRV[entry] = out
    return out


def bare(entry: str) -> str:
    """Запись без адреса имени после «#»: он может смениться, а сервер — тот же."""
    return entry.split("#", 1)[0]


def shown_as(cfg: dict, entry: str) -> str:
    """Запись, как её вписал человек: адрес после «#» — только вписанный им самим. Какие нашла панель, говорит она (cfg shown); нет
    этого поля — все."""
    known = (cfg or {}).get("shown")
    return bare(entry) if known is None else known.get(entry, entry)


def a_query(name: str) -> bytes:
    """Запрос адреса IPv4 имени (с флагом рекурсии)."""
    labels = b"".join(bytes([len(x)]) + x.encode("ascii") for x in name.rstrip(".").split(".") if x)
    return struct.pack("!6H", secrets.randbelow(65536), 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", T_A, 1)


def skip_name(msg: bytes, off: int) -> int:
    """Смещение сразу после имени (с учётом сжатия: указатель занимает 2 байта)."""
    while True:
        if off >= len(msg):
            raise ValueError("name")
        n = msg[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        if n & 0xC0:
            raise ValueError("label")
        off += 1 + n


def read_name(msg: bytes, off: int) -> str:
    """Имя из вопроса (без сжатия — в вопросе его не бывает), строчными буквами."""
    labels = []
    start = off
    while True:
        n = msg[off]
        if n == 0:
            return ".".join(labels).lower() + "."
        if n & 0xC0:
            raise ValueError("label")
        label = msg[off + 1:off + 1 + n]
        if b"." in label:
            # метка «victim.site» + «test» дала бы то же имя «victim.site.test.», что у обычного вопроса, и
            # ответ «нет такого имени» на неё из кэша получили бы другие клиенты
            raise ValueError("label")
        labels.append(label.decode("ascii", "replace"))
        off += 1 + n
        if off - start > 255:           # имя в DNS — не длиннее 255 байт (RFC 1035 §3.1)
            raise ValueError("name")


def parse_query(msg: bytes) -> dict | None:
    """Запрос клиента → {id, name, qtype, qclass, qend, udp_max} или None, если это не запрос."""
    if len(msg) < 12:
        return None
    qid, flags, qd, an, ns, ar = struct.unpack("!6H", msg[:12])
    if flags & 0x8000 or (flags >> 11) & 0xF != 0 or qd != 1:
        return None                                  # ответ, не QUERY или не один вопрос
    try:
        name = read_name(msg, 12)
        qend = skip_name(msg, 12) + 4
        if qend > len(msg):
            return None
        qtype, qclass = struct.unpack("!HH", msg[qend - 4:qend])
        udp_max, edns, do = 512, False, False
        off = qend
        for _ in range(an + ns + ar):               # ищем OPT (EDNS0): размер UDP клиента и флаг DO (подписи DNSSEC)
            off = skip_name(msg, off)
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", msg[off:off + 10])
            if rtype == T_OPT:
                udp_max, edns, do = max(512, min(rclass, 4096)), True, bool(ttl & 0x8000)
            off += 10 + rdlen
    except (ValueError, IndexError, struct.error):
        return None
    return {"id": qid, "name": name, "qtype": qtype, "qclass": qclass, "qend": qend, "udp_max": udp_max,
            "edns": edns, "do": do}


def ttl_fields(msg: bytes) -> tuple[int, list[int], int | None]:
    """→ (rcode, смещения полей TTL всех записей, кроме OPT; TTL для отрицательного ответа из SOA)."""
    _id, flags, qd, an, ns, ar = struct.unpack("!6H", msg[:12])
    off = 12
    for _ in range(qd):
        off = skip_name(msg, off) + 4
    offs, neg = [], None
    for i in range(an + ns + ar):
        off = skip_name(msg, off)
        rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", msg[off:off + 10])
        if rtype != T_OPT:
            offs.append(off + 4)
            if rtype == T_SOA and an <= i < an + ns:
                # отрицательный ответ хранится min(TTL записи SOA, поле MINIMUM) — RFC 2308
                rd = off + 10
                try:
                    p = skip_name(msg, skip_name(msg, rd)) + 16
                    neg = min(ttl, struct.unpack("!I", msg[p:p + 4])[0])
                except (ValueError, struct.error):
                    neg = ttl
        off += 10 + rdlen
    if off > len(msg):
        raise ValueError("short")
    return flags & 0xF, offs, neg


def cache_ttl(msg: bytes) -> tuple[int, list[int]]:
    """Сколько хранить ответ (0 — не хранить) и где в нём поля TTL."""
    rcode, offs, neg = ttl_fields(msg)
    an = struct.unpack("!H", msg[6:8])[0]
    if rcode == RC_NXDOMAIN or (rcode == 0 and an == 0):
        return min(NEG_TTL_MAX, neg if neg is not None else NEG_TTL_DEFAULT), offs
    if rcode != 0:
        return 0, offs                               # SERVFAIL и прочее не храним
    ttls = [struct.unpack("!I", msg[o:o + 4])[0] for o in offs[:an]] or [0]
    return min(min(ttls), TTL_MAX), offs


def answer_v4(msg: bytes) -> list[tuple[str, int]]:
    """Адреса IPv4 из раздела ответов (вместе с теми, что после CNAME): [(адрес, TTL)]."""
    _id, _flags, qd, an, _ns, _ar = struct.unpack("!6H", msg[:12])
    off = 12
    for _ in range(qd):
        off = skip_name(msg, off) + 4
    out = []
    for _ in range(an):
        off = skip_name(msg, off)
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", msg[off:off + 10])
        off += 10
        if rtype == T_A and rclass == 1 and rdlen == 4 and off + 4 <= len(msg):
            out.append((socket.inet_ntoa(msg[off:off + 4]), ttl))
        off += rdlen
    return out


def match(name: str, doms: set[str]) -> bool:
    """Имя (с точкой в конце или без) есть в списке — само или как поддомен (как в sniproxy.py)."""
    if len(name) > 254:                 # не имя DNS; на нём перебор суффиксов занял бы секунды
        return False
    labels = name.rstrip(".").split(".")
    return any(".".join(labels[i:]) in doms for i in range(len(labels)))


def with_ttl(msg: bytes, offs: list[int], minus: int) -> bytes:
    """Ответ из кэша: TTL всех записей уменьшены на прошедшее время."""
    b = bytearray(msg)
    for o in offs:
        ttl = struct.unpack("!I", b[o:o + 4])[0]
        b[o:o + 4] = struct.pack("!I", max(0, ttl - minus))
    return bytes(b)


def error_reply(query: bytes, q: dict, rcode: int) -> bytes:
    """Ответ без записей с кодом ошибки: заголовок и вопрос запроса."""
    flags = struct.unpack("!H", query[2:4])[0]
    flags = 0x8000 | (flags & 0x7900) | 0x0080 | rcode       # QR, OPCODE/RD/CD как в запросе, RA
    return struct.pack("!6H", q["id"], flags, 1, 0, 0, 0) + query[12:q["qend"]]


def _for_client(reply: bytes, query: bytes, q: dict) -> bytes:
    """Ответ сервера (из кэша или на запрос другого клиента, Д1) — этому клиенту: его ID и вопрос, как задал он (регистр
    букв), а не первый, чей ответ лёг в кэш или чей запрос ушёл к серверу."""
    if reply[4:6] == b"\x00\x01":
        reply = reply[:12] + query[12:q["qend"]] + reply[q["qend"]:]
    return struct.pack("!H", q["id"]) + reply[2:]


def truncated(reply: bytes, q: dict) -> bytes:
    """Ответ не влезает в UDP клиента: только заголовок и вопрос с флагом TC — клиент спросит по TCP."""
    flags = struct.unpack("!H", reply[2:4])[0] | 0x0200
    return reply[:2] + struct.pack("!H", flags) + struct.pack("!4H", 1, 0, 0, 0) + reply[12:q["qend"]]


# ---------------------------------------------------------------- DoT / DoH
class Conn:
    """Открытое TLS-соединение к серверу DNS."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader, self.writer = reader, writer
        self.used = time.monotonic()
        self.reusable = True

    def close(self) -> None:
        try:
            self.writer.close()
        except Exception:  # noqa: BLE001
            pass


class Seats:
    """Места у одного сервера DNS на одном пути — по клиентам, а не по порядку имён (Ч1а.05): n всего, клиенту — each; остальные
    его имена ждут. Одного предела мало, когда шумящих несколько: пятеро занимали все соединения обоих серверов, и имена соседа
    ждали в общей очереди за их именами (песочница: 169 из 249 без ответа). Поэтому (_may, rank):
    - свободное место — клиенту, чьи имена не держат его подолгу (SLOW_HOLD), среди равных — тому, кто держит меньше;
    - последняя четверть мест (kept) — не тем, чьи держат подолгу, и не тем, у кого each уже есть;
    - сверх each — можно, пока свободно больше этой четверти и имена не держат место подолгу: страница с десятками новых имён у
      обычного клиента открывается, как раньше (дорога 200 мс, 20 имён разом: с твёрдым пределом — 0,65 с вместо 0,43).
    Очередь — у сервера, а не до них: есть следующий сервер — ждать не дольше QUEUE_WAIT (Busy, Ч1а.06). С очередью до серверов
    медленный первый (3 с на ответ) занимал весь предел клиента, и второй, который отвечает сразу, оставался не спрошен."""

    def __init__(self, n: int, each: int = 0):
        self.free, self.each, self.kept = n, each or n // 2, n // 4
        self.held: dict[str, int] = {}                      # клиент → сколько мест держит
        self.hold: dict[str, float] = {}                    # клиент → сколько секунд держат место его имена (сглажено)
        self.wait: dict[str, dict] = {}                     # клиент → его ждущие ({future: запрос}), по порядку

    def rank(self, who: str) -> tuple:
        """Кому место раньше (меньше — раньше): держат ли его имена место подолгу, сколько держит."""
        return self.hold.get(who, 0.0) > SLOW_HOLD, self.held.get(who, 0)

    def _may(self, slow: bool, held: int) -> bool:
        if held < self.each:
            return self.free > (self.kept if slow else 0)
        return not slow and self.free > self.kept

    def _deal(self) -> None:
        while self.free > 0 and self.wait:
            who = best = None
            for w in self.wait:
                r = self.rank(w)
                if (best is None or r < best) and self._may(*r):
                    who, best = w, r
                    if r == (False, 0):
                        break                   # лучше не бывает: под перегрузкой ждущих — сотни, и такие почти все
            if who is None:
                return                          # остальные места освободят те, кто их держит
            fut = next(iter(self.wait[who]))
            self._unwait(who, fut)
            if not fut.done():
                self.free -= 1
                self.held[who] = self.held.get(who, 0) + 1
                fut.set_result(who)

    def _unwait(self, who: str, fut) -> None:
        self.wait[who].pop(fut, None)
        if not self.wait[who]:
            del self.wait[who]

    def _give_back(self, who: str, took: float | None = None) -> None:
        self.free += 1
        n = self.held.get(who, 1) - 1
        if n > 0:
            self.held[who] = n
        else:
            self.held.pop(who, None)
        if took is not None:
            # одно медленное имя — ещё не «подолгу», два-три подряд — да
            self.hold[who] = 0.8 * self.hold.get(who, 0.0) + 0.2 * took
        self._deal()

    async def _take(self) -> str:
        """Место имени (_REC) его клиента → чьё оно (другой клиент, который ждёт то же имя, мог отдать своё: move). Спешить
        (_HURRY) — Busy через QUEUE_WAIT, иначе — TimeoutError через TURN_WAIT."""
        rec = _REC.get()
        who = rec.ip if rec is not None else ""
        fut = asyncio.get_running_loop().create_future()
        self.wait.setdefault(who, {})[fut] = rec
        self._deal()
        if fut.done():
            return fut.result()
        if rec is not None:
            rec.seat = (self, fut)
            rec.queued = rec.queued or self.held.get(who, 0) >= self.each
        hurry = _HURRY.get()
        try:
            return await asyncio.wait_for(fut, QUEUE_WAIT if hurry else TURN_WAIT)
        except BaseException as e:
            if fut.done() and not fut.cancelled():
                self._give_back(fut.result())   # место дали в тот же миг, когда ждать перестали
            else:
                for w in [w for w, x in self.wait.items() if fut in x]:
                    self._unwait(w, fut)
            if hurry and isinstance(e, asyncio.TimeoutError):
                raise Busy from None
            raise
        finally:
            if rec is not None:
                rec.seat = None

    def move(self, fut, who: str) -> None:
        """Имя, которое ждёт места одного клиента, спросил другой (who): у кого очередь короче — на том и пойдёт. Иначе сосед,
        спросивший то же имя, ждал бы чужой очереди."""
        was = next((w for w, x in self.wait.items() if fut in x), None)
        if was is None or self.rank(who) >= self.rank(was):
            return
        rec = self.wait[was][fut]
        self._unwait(was, fut)
        self.wait.setdefault(who, {})[fut] = rec
        self._deal()

    async def run(self, work):
        """work() — на месте клиента этого имени."""
        who = await self._take()
        began = time.monotonic()
        try:
            return await work()
        finally:
            self._give_back(who, time.monotonic() - began)


class Pool:
    """Соединения к одному серверу по одному пути: не больше POOL_SIZE, по одному запросу на соединение.
    Сервер мог закрыть простаивавшее соединение — тогда запрос повторяется на новом."""

    def __init__(self, open_fn):
        self.open_fn = open_fn
        self.idle: list[Conn] = []
        self.seats = Seats(POOL_SIZE, PER_CLIENT)

    async def run(self, fn):
        return await self.seats.run(lambda: self._use(fn))

    async def _use(self, fn):
        conn = None
        while self.idle and conn is None:
            c = self.idle.pop()
            if c.reusable and time.monotonic() - c.used < POOL_IDLE and not c.reader.at_eof():
                conn = c
            else:
                c.close()
        fresh, opened = conn is None, _OPENED.get()
        if fresh:
            if opened is not None:
                opened.append(1)
            conn = await self.open_fn()
        try:
            result = await fn(conn)
        except BaseException as e:
            conn.close()                         # и при отмене снаружи (срок в forward): иначе соединение брошено
            if fresh or not isinstance(e, Exception):
                raise
            if opened is not None:
                opened.append(1)
            conn = await self.open_fn()          # старое соединение уже закрыто сервером
            try:
                result = await fn(conn)
            except BaseException:
                conn.close()
                raise
        conn.used = time.monotonic()
        if conn.reusable:
            self.idle.append(conn)
        else:
            conn.close()
        return result

    async def once(self, fn):
        """Запрос на своём новом соединении — мимо очереди (POOL_SIZE) и простаивающих соединений, потом соединение
        закрывается. Так идёт проверка пути (П31): все соединения пула могут быть заняты медленными именами, и проверка,
        ждущая очереди, сочла бы живой сервер молчащим."""
        conn = await self.open_fn()
        try:
            return await fn(conn)
        finally:
            conn.close()

    def close(self) -> None:
        for c in self.idle:
            c.close()
        self.idle.clear()


async def dot_query(conn: Conn, msg: bytes) -> bytes:
    conn.writer.write(struct.pack("!H", len(msg)) + msg)
    await conn.writer.drain()
    n = struct.unpack("!H", await conn.reader.readexactly(2))[0]
    return await conn.reader.readexactly(n)


async def doh_query(conn: Conn, msg: bytes, host: str, path: str = "/dns-query") -> bytes:
    """POST по HTTP/1.1 с keep-alive (RFC 8484); path — из адреса DoH (обычно /dns-query). Сервер выбрал HTTP/2 (ALPN)
    — запрос по HTTP/2 (dohttp.h2_query)."""
    if getattr(conn, "h2", None) is not None:
        return await dohttp.h2_query(conn, msg, host, path)
    conn.writer.write((f"POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: awg-router\r\n"
                       f"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n"
                       f"Content-Length: {len(msg)}\r\n\r\n").encode() + msg)
    await conn.writer.drain()
    status = (await conn.reader.readline()).decode("latin-1").split()
    if len(status) < 2:
        raise OSError("DoH: no answer")
    headers = {}
    while True:
        line = (await conn.reader.readline()).decode("latin-1")
        if line in ("\r\n", "\n", ""):
            break
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    if headers.get("connection", "").lower() == "close":
        conn.reusable = False
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = b""
        while True:
            size = int((await conn.reader.readline()).split(b";")[0].strip() or b"0", 16)
            if size + len(body) > DOH_BODY_MAX:
                raise OSError("DoH: answer too long")
            if size == 0:
                await conn.reader.readline()
                break
            body += await conn.reader.readexactly(size)
            await conn.reader.readline()
    elif "content-length" in headers:
        if int(headers["content-length"]) > DOH_BODY_MAX:
            raise OSError("DoH: answer too long")     # ответ DNS не больше 64 КБ; иначе читали бы сколько скажет сервер
        body = await conn.reader.readexactly(int(headers["content-length"]))
    else:
        conn.reusable = False
        body = await conn.reader.read(65535)
    if status[1] != "200":
        raise OSError(f"DoH: HTTP {status[1]}")
    return body


# ---------------------------------------------------------------- сервер
class Asking:
    """Запрос в пути, который ждут одинаковые запросы (Д1): сколько ждут сверх первого (waiting, Е3), когда начат;
    вторая попытка (Ж1): hedge — её задача, early — её ответ, пока первый не пришёл (future; done — ответ уже есть или
    ждать вторую попытку больше незачем), spare — её SERVFAIL (ответ, если первый не получит никакого), won — ответ
    запроса дала она, path — состояние пути, взятое до ожидания (DirectPath); paths — у пути с сервером на каждого
    (each): метка пути «напрямую» → его состояние, тоже взятое до ожидания. Места у серверов (Seats): ip — клиент, спросивший
    первым; seat — где имя сейчас ждёт места (Seats, future); queued — ждало потому, что у клиента уже PER_CLIENT имён там."""
    __slots__ = ("waiting", "started", "hedge", "early", "spare", "won", "path", "paths", "ip", "seat", "queued")

    def __init__(self, ip: str = ""):
        self.waiting, self.started, self.won = 0, time.monotonic(), False
        self.hedge = self.early = self.spare = self.path = self.paths = None
        self.ip, self.seat, self.queued = ip, None, False


def legs_of(route) -> tuple | None:
    """Путь у каждого сервера (each, этап 2.3, часть 2в): ((сервер, метка, tcp), …) по порядку; None — у всех серверов
    один путь (mark, tcp). Испорченная запись пропускается: такой сервер не спрашивается (не своим путём — никогда)."""
    each = route.get("each") if isinstance(route, dict) else None
    if each is None:
        return None
    out = []
    for e in each if isinstance(each, (list, tuple)) else ():
        try:
            s, m, t = e
            if isinstance(s, str) and s:
                out.append((s, int(m or 0), bool(t)))
        except (TypeError, ValueError):
            continue
    return tuple(out)


class DirectPath:
    """Серверы DNS на одном пути «напрямую»: когда последний раз ответили (ok_at) и когда проверка решила «не отвечают»
    (fail_at), probe — идущая проверка пути после имени без ответа (asyncio.Task)."""
    __slots__ = ("ok_at", "fail_at", "probe")

    def __init__(self):
        self.ok_at = self.fail_at = 0.0
        self.probe = None


# настройки о том, где и кому программа отвечает (этап 2.4, часть 2б): адреса, на которых она слушает, и подсети клиентов.
# Новые настройки, которые отличаются только ими (выключатель протокола), — без сброса путей, серверов, кэша и соединений
LISTEN_KEYS = ("listen", "clients", "client_nets", "behind")


def listen_list(cfg: dict) -> list[str]:
    """Адреса, на которых слушает программа: listen — адрес строкой (как до 1.27.0) или список (режим хоста — адреса всех
    включённых серверов, этап 2.4, часть 2б)."""
    v = cfg.get("listen")
    if isinstance(v, str):
        return [v] if v else []
    return list(dict.fromkeys(a for a in v or () if isinstance(a, str) and a))


def _nets_of(cfg: dict) -> list:
    nets = [ipaddress.ip_network(n, strict=False) for n in cfg.get("client_nets") or ()]
    if not nets and cfg.get("clients"):
        nets = [ipaddress.ip_network(cfg["clients"], strict=False)]
    return nets


@functools.lru_cache(maxsize=64)
def _net(text: str):
    return ipaddress.ip_network(text, strict=False)


def proto_of_net(cfg: dict, ip: str) -> dict | None:
    """Общий путь и политика протокола клиента, когда они не как у AmneziaWG (cfg nets: подсеть → {"route", "policy"}; этап 3.1,
    часть 2): клиент, которого в настройках нет, — по «По умолчанию» своего протокола. None — как у AmneziaWG."""
    nets = cfg.get("nets")
    if not nets:
        return None
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return next((v for n, v in nets.items() if a in _net(n)), None)


def _rest(cfg: dict, nets) -> dict:
    """Настройки без того, где и кому отвечать, а пути клиентов и правила по доменам — только клиентов подсетей nets. Записи
    протоколов (nets) — тоже только этих подсетей, а записи клиентов — только отличные от того, что у них было бы и так: со своей
    общей политикой у WireGuard в настройках перечислены все личные, и выключатель WireGuard убирал бы их у AmneziaWG. Правила
    — по содержанию, а не по имени политики (Ч1а.01): имена — порядковые номера (их даёт движок), и без клиентов выключенного
    WireGuard у остальных они сдвигались, а политики ушедших пропадали — «другие настройки» при тех же правилах. Списки правил
    перечитываются и при лёгком перечитывании (_load_lists), в ключах кэша и запросов в пути имён политик нет."""
    def inn(ip) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in nets)
    out = {k: v for k, v in cfg.items() if k not in (*LISTEN_KEYS, "nets")}
    mine = {n: v for n, v in (cfg.get("nets") or {}).items() if _net(n) in nets}
    if isinstance(cfg.get("routes"), dict):
        out["routes"] = {ip: r for ip, r in cfg["routes"].items()
                         if inn(ip) and r != (proto_of_net(cfg, ip) or {"route": cfg.get("default")})["route"]}
    out["net_routes"] = {n: v["route"] for n, v in mine.items()}
    dom = cfg.get("dom")
    if isinstance(dom, dict) and isinstance(dom.get("clients"), dict):
        pols, files = dom.get("policies") or {}, dom.get("lists") or {}

        def rules(name):
            return [(r, [files.get(lid) for lid in r[0]]) for r in pols.get(name) or ()]
        common = rules("p_global")
        usual = lambda ip: rules(n["policy"]) if (n := proto_of_net(cfg, ip)) else common  # noqa: E731
        own = {ip: rules(p) for ip, p in dom["clients"].items() if inn(ip)}
        out["dom"] = {**{k: v for k, v in dom.items() if k not in ("clients", "policies", "lists")}, "global": common,
                      "nets": {n: rules(v["policy"]) for n, v in mine.items()},
                      "own": {ip: r for ip, r in own.items() if r != usual(ip)}}
    return out


def listen_only(old: dict, new: dict) -> bool:
    """Новые настройки отличаются от прежних только тем, где и кому программа отвечает: адресами и подсетями клиентов (и
    путями клиентов тех подсетей, которые ушли или пришли), — выключили или включили сервер одного протокола. Тогда
    перечитывать нечего: пути и серверы остальных клиентов те же. Прежних нет (первый запуск) — нет."""
    if not old:
        return False
    try:
        common = [n for n in _nets_of(old) if n in _nets_of(new)]
        return _rest(old, common) == _rest(new, common)
    except (ValueError, TypeError, IndexError):
        return False


def _moved_exits(old: dict, new: dict) -> set[int]:
    """Метки выходов, чей конфиг сменился, — и удалённых, и новых (cfg exits: метка → отпечаток конфига; Ч1а.08)."""
    a, b = (c.get("exits") if isinstance(c.get("exits"), dict) else {} for c in (old, new))
    return {int(m) for m in {*a, *b} if a.get(m) != b.get(m) and str(m).isdigit()}


def _through(path, marks: set) -> bool:
    """Путь из ключа кэша — через один из выходов marks: метка одного пути или серверы со своими путями (legs_of)."""
    return any(m in marks for _, m, _ in path) if isinstance(path, tuple) else path in marks


class ServerState:
    """Один сервер DNS на одном пути (вариант В, этап 2.3, часть 2д): last — в конце очереди этого пути (его проверка не
    прошла; до ответа проверке или имени), since — с какого времени (time.time), checked — когда начата последняя проверка
    (monotonic), ok_at — когда последний раз ответил (monotonic: проверка, начатая раньше, его в конец не ставит), probe —
    идущая проверка (asyncio.Task). Ключ — (своя запись правила?, сервер или запись как вписана, метка пути)."""
    # refuses — этому пути он не служит: отказал (REFUSED) и имени, и контрольному запросу (Ю2.09); asked — эта проверка
    __slots__ = ("last", "since", "checked", "ok_at", "probe", "refuses", "asked")

    def __init__(self):
        self.last = self.refuses = False
        self.asked = None
        self.since = 0.0
        self.checked = self.ok_at = -1e9
        self.probe = None


class ServerTimes:
    """Время ответов одного общего сервера на одном пути (#96): last — последние (когда, сколько с), names — имён этим путём (затухает),
    ok_at и fail_at — когда ответил и когда не ответил на вопрос о времени (monotonic), tcp — путь по TCP."""
    __slots__ = ("last", "names", "ok_at", "fail_at", "tcp")

    def __init__(self):
        self.last: collections.deque = collections.deque(maxlen=TIMES)
        self.names, self.tcp = 0.0, False
        self.ok_at = self.fail_at = -1e9

    def answered(self, took: float) -> None:
        self.ok_at = time.monotonic()
        self.last.append((self.ok_at, took))

    def ms(self) -> float | None:
        now = time.monotonic()
        got = sorted(took for at, took in self.last if now - at < TIMES_AGE)
        return got[len(got) // 2] * 1000 if got else None


def _dp_attr(name: str) -> property:
    """Прежние имена (direct_ok_at и др.) — путь с адреса системы, метка 0: их читают статистика и тесты."""
    return property(lambda s: getattr(s._dp(0), name), lambda s, v: setattr(s._dp(0), name, v))


class Proxy:
    direct_ok_at, direct_fail_at, _direct_probe = _dp_attr("ok_at"), _dp_attr("fail_at"), _dp_attr("probe")
    self_addrs: frozenset = frozenset()     # адреса DNS на сервере (свой и других протоколов) — load; тесты — __new__
    lan = behind.Behind()                   # сети за клиентами: чей это адрес — load

    def __init__(self, conf_path: str):
        self.conf_path = conf_path
        self.cfg: dict = {}
        self.net = None
        self.cache: dict[tuple, tuple[float, int, bytes, list[int]]] = {}
        self.cache_bytes = 0
        self.stats = {"queries": 0, "cached": 0, "errors": 0, "refused": 0}
        self.last_ok = 0.0                  # когда серверы DNS последний раз ответили
        # шифрованный DNS на путях «напрямую»: метка пути (0 — адрес системы) → DirectPath
        self.dpaths: dict[int, DirectPath] = {}
        self.last_error, self.last_error_at = "", 0.0
        self.inflight = 0
        self.hedging: dict[int, int] = {}   # метка пути → вторых попыток сейчас (Ж1, HEDGE_MAX)
        self.pools: dict[tuple, Pool] = {}
        # молчащие серверы (вариант В, этап 2.3, часть 2д): (своя запись?, сервер, метка пути) → ServerState
        self.sstates: dict[tuple, ServerState] = {}
        self.dom_lists: dict[str, set[str]] = {}
        self._dom_files: dict[str, tuple] = {}       # путь → (признаки файла, разобранное): SIGHUP не разбирает заново
        self.active: dict[str, dict] = {}            # клиент → его имена в пути (Asking), старые первыми (Ч1а.05, _full)
        self.seats: dict[tuple, Seats] = {}          # места у сервера без пула соединений: (сервер, метка) → Seats
        self.mins: dict[int, list[int]] = {}         # минута → [имён, без ответа или поздно] (Ч1а.09, _tally)
        self.times: dict[tuple, ServerTimes] = {}    # (общий сервер без адреса, метка пути) → время его ответов (#96)
        self.names: dict[tuple, tuple] = {}          # (метка, имя сервиса DNS) → (адрес | None, до какого времени)
        self.finding: dict[tuple, asyncio.Future] = {}   # и поиск адреса, который идёт (Ч1а.04)
        self.asking: dict[tuple, asyncio.Future] = {}    # одинаковые запросы в пути (Д1): ключ → общая задача
        self.joins: dict[asyncio.Future, Asking] = {}    # общая задача → её запрос (ждущие, места, вторая попытка)
        self.followers = 0                               # ждущих сверх первого у всех вместе (Е3)
        self.load()

    stale = False       # SIGHUP пришёл, а настройки ещё не перечитаны (ставит обработчик сигнала, main)

    def fresh(self) -> bool:
        """Новые настройки — раньше вопроса, который пришёл после них. Обработчик SIGHUP в цикле событий ждёт своей очереди: программа
        замерла (процессор занят, памяти не хватает), настройки сменились, и вопрос из очереди сокета уходил прежним путём — имя
        нового устройства шло мимо «Блокировать» и своего выхода (Ю2.06). False — настройки не прочитались."""
        if not self.stale:
            return True
        self.stale = False      # до чтения: сигнал посреди него — перечитать ещё раз
        try:
            self.load()
        except (OSError, ValueError) as e:
            print(f"dnsproxy: config: {e}", flush=True)
            return False
        return True

    def load(self) -> None:
        with open(self.conf_path) as f:
            cfg = json.load(f)
        old = self.cfg
        # поменялось только где и кому отвечать (выключили или включили сервер одного протокола — этап 2.4, часть 2б: одна
        # программа на клиентов всех протоколов): пути, серверы, кэш, соединения и запросы в пути не трогаются — клиенты
        # остальных протоколов ничего не замечают. Те же настройки (сменился файл списка доменов) — как раньше, целиком
        light = old != cfg and listen_only(old, cfg)
        self.net = ipaddress.ip_network(cfg["clients"], strict=False) if cfg.get("clients") else None
        # подсети всех входов (1.27.0, этап 2.2: и клиенты WireGuard спрашивают этот DNS); нет поля — одна подсеть, как было
        self.nets = tuple(ipaddress.ip_network(n, strict=False) for n in cfg.get("client_nets") or ()) or \
            ((self.net,) if self.net else ())
        self.lan = behind.Behind(cfg.get("behind"))
        self.up_port = int(cfg.get("upstream_port") or PORT)     # не 53 — только в тестах
        # адреса этого DNS: свой DNS правила с таким адресом спрашивал бы сам себя (domain_route его пропускает). И адреса
        # DNS на сервере, где программа сейчас не слушает (cfg self: выключенный протокол, адреса серверов в VPN в режиме
        # контейнера): общий сервер 10.8.2.1 гонял бы запрос по кругу. Свои адреса — только когда слушаем порт, на котором
        # спрашиваем серверы (53; в тестах с upstream_port — нет); self — всегда
        here = self.up_port == int(cfg.get("port") or PORT)
        mine = listen_list(cfg)
        own = (mine if here else []) + [a for a in cfg.get("self") or () if isinstance(a, str)]
        self.self_addrs = frozenset(a for a in own if a)
        self.self_addr = (mine[0] if mine else None) if here else None
        self.cfg = cfg
        if not light:
            self._reset(old, cfg)
        # время ответов — о путях, которыми общие серверы спрашивают сейчас: метка остановленного выхода увела бы вопрос напрямую. И
        # после выключателя протокола: путь его клиентов — уже не из них (Ю2.08)
        self.ways = self._plan_ways(cfg)
        self.times = {k: v for k, v in self.__dict__.get("times", {}).items() if any(k[1] == m for m, _ in self.ways.get(k[0]) or ())}
        self._load_lists(cfg)

    def _reset(self, old: dict, cfg: dict) -> None:
        """Новые пути, серверы или правила (SIGHUP, кроме одной смены того, где и кому отвечать): кэш, состояния путей и
        серверов, адреса имён сервисов DNS, соединения — заново по тому, что поменялось."""
        # другие серверы или шифрование. У записи с именем сменился только найденный адрес (#96) — сервер тот же: кэш имён и
        # состояние путей в силе (панель ищет адреса заново раз в 10 минут)
        ups, was = cfg.get("upstreams") or [], old.get("upstreams") or []
        new_up = not old or list(dict.fromkeys(map(bare, was))) != list(dict.fromkeys(map(bare, ups))) or old.get("encrypt") != cfg.get("encrypt")
        if old and new_up:
            self.cache.clear()                       # другие серверы — старые ответы не нужны
            self.cache_bytes = 0
            # и «не отвечают напрямую» было о прежних серверах или прежнем шифровании
            self.dpaths = {}
            self.mins = {}                           # и доля имён без ответа (Ч1а.09)
            self.times = {}                          # и время их ответов (#96)
        moved = _moved_exits(old, cfg)
        if moved:
            # выход сменил конфиг или новый занял номер удалённого (Ч1а.08): ответы, полученные через прежний, — адреса сайтов
            # для его страны
            for k in [k for k in self.cache if _through(k[0], moved)]:
                self.cache_bytes -= len(self.cache.pop(k)[2])
        # адреса имён сервисов DNS: пути и общие серверы могли смениться — найти заново; прежние — пока не нашлись (Ч1а.04)
        self.names = {k: (ip, min(at, time.monotonic())) for k, (ip, at) in self.__dict__.get("names", {}).items() if ip}
        self.finding = {}
        # запросы, начатые до SIGHUP, отвечают своим клиентам, а новые к ним не присоединяются (Д1): серверы,
        # шифрование или пути правил могли смениться
        self.asking = {}
        # молчащие серверы (вариант В): другие общие серверы или шифрование — их состояние было о прежних; записи своего DNS
        # — только тех, что остались в правилах (та же запись — тот же сервер и способ: её проверка в силе). Общий с новым
        # адресом — тоже заново: молчал прежний адрес
        entries = {e for rules in ((cfg.get("dom") or {}).get("policies") or {}).values()
                   for r in rules or () if isinstance(r, (list, tuple)) and len(r) >= 3 for e in r[2] or ()}
        self.sstates = {k: v for k, v in self.__dict__.get("sstates", {}).items()
                        if (k[1] in entries if k[0] else not new_up and (k[1] in ups or "://" not in k[1])) and k[2] not in moved}
        self.times = {k: v for k, v in self.__dict__.get("times", {}).items() if k[1] not in moved}
        self.served = {}
        for p in self.pools.values():                # пути, серверы или сертификаты могли смениться
            p.close()
        self.pools.clear()
        self.seats = {}
        for p in self.__dict__.setdefault("h3pools", {}).values():
            p.close()
        self.h3pools.clear()
        self.ctx, self.ctx_doh = tls_contexts(cfg.get("ca_file") or None)      # ca_file — только в тестах
        if cfg.get("libssl") and dohttp.LIBSSL != (cfg["libssl"],):      # путь к libssl с QUIC — только в тестах
            dohttp.LIBSSL, dohttp._lib, dohttp._lib_tried = (cfg["libssl"],), None, False

    def _load_lists(self, cfg: dict) -> None:
        """Правила по доменам и их списки (файл, который не поменялся, заново не разбирается)."""
        self.dom = cfg.get("dom") or {}
        lists, files = {}, {}
        for lid, path in (self.dom.get("lists") or {}).items():
            try:
                with open(path) as f:
                    st = os.fstat(f.fileno())
                    sig = (st.st_ino, st.st_size, st.st_mtime_ns)
                    hit = self._dom_files.get(path)
                    lists[lid] = hit[1] if hit and hit[0] == sig else {x.strip() for x in f if x.strip()}
                files[path] = (sig, lists[lid])
            except OSError as e:
                print(f"dnsproxy: list {lid}: {e}", flush=True)
        self.dom_lists, self._dom_files = lists, files

    def domain_route(self, ip: str, name: str):
        """Правило по доменам политики клиента, в чей список входит имя: (путь, серверы) — разбирать через выход правила у
        своих серверов DNS правила (пусто — у общих); None — имя ни в одном правиле. Правило — [списки, путь] или [списки,
        путь, серверы] (у политики со своим DNS).
        Путь None — правило «Блокировать»: имя — обычным путём клиента у общих серверов, свой DNS не спрашивается. Путь False
        — выход правила сейчас в блоке (подключается, лежит с резервом «Блокировать», лимит): отказ (Ч6.23; до 1.27.0 — тоже
        путём клиента, часто прямо с сервера, — мимо выхода). Свой DNS с адресом, на котором слушает этот DNS,
        пропускается: он спрашивал бы сам себя."""
        pol = (self.dom.get("clients") or {}).get(ip)
        if pol is None:
            pol = (proto_of_net(getattr(self, "cfg", None) or {}, ip) or {}).get("policy", "p_global")
        for rule in (self.dom.get("policies") or {}).get(pol) or ():
            if any(match(name, self.dom_lists.get(lid) or ()) for lid in rule[0]):
                if len(rule) >= 3:
                    own = () if not rule[1] else tuple(s for s in rule[2] or () if s not in self.self_addrs)
                    return rule[1], own
                return rule[1], ()
        return None

    def _dp(self, mark: int) -> DirectPath:
        d = self.__dict__.setdefault("dpaths", {})          # тесты собирают Proxy и через __new__
        p = d.get(mark)
        if p is None:
            p = d[mark] = DirectPath()
        return p

    def is_direct(self, mark: int) -> bool:
        """Путь «напрямую»: с адреса системы (метка 0) или «Напрямую — адрес» (метки адресов, cfg addr_marks)."""
        if not mark:
            return True
        lo, hi = ((getattr(self, "cfg", None) or {}).get("addr_marks") or (0, -1))[:2]
        return lo <= mark <= hi

    def route(self, ip: str) -> dict | None:
        """Путь запросов клиента: {"mark", "tcp"}; None — блок. Своего нет — путь его протокола (proto_of_net), иначе общий."""
        r = (self.cfg.get("routes") or {}).get(ip, "default")
        if r != "default":
            return r
        n = proto_of_net(self.cfg, ip)
        return n["route"] if n else self.cfg.get("default")

    def allowed(self, ip: str) -> bool:
        try:
            nets = getattr(self, "nets", None) or ((self.net,) if self.net else ())
            if not nets:
                return True
            a = ipaddress.ip_address(ip)
            return any(a in n for n in nets)
        except ValueError:
            return False

    def client(self, ip: str) -> str | None:
        """Чей это запрос: адрес клиента; компьютер за роутером-клиентом — адрес роутера, и путь имён, и места у серверов — его (Я14.10).
        None — не клиент: не отвечать."""
        return self.lan.owner(ip) or (ip if self.allowed(ip) else None)

    async def resolve(self, query: bytes, q: dict, ip: str) -> bytes:
        self.stats["queries"] += 1
        if q["name"] == CANARY:
            # первой строкой: ответ — свой, любому типу и классу запроса, до правил по доменам, своего DNS правил, пути
            # клиента и блока — ни один сервер выше это имя не спрашивает (там оно есть), и клиент в блоке, временном тоже,
            # получает тот же сигнал, а не отказ
            self.stats["canary"] = self.stats.get("canary", 0) + 1
            return error_reply(query, q, RC_NXDOMAIN)
        dom = self.domain_route(ip, q["name"]) if self.dom else None
        route = dom[0] if dom and dom[0] is not None else self.route(ip)
        servers = dom[1] if dom else ()
        if dom:
            self.stats["by_rule"] = self.stats.get("by_rule", 0) + 1
        if not route:               # None — клиент в блоке; False — выход правила сейчас в блоке (Ч6.23)
            self.stats["refused"] += 1
            return error_reply(query, q, RC_REFUSED)
        if q["qtype"] == T_AAAA and q["qclass"] == 1:
            # В туннеле только IPv4 (у клиентов нет адреса IPv6, правила панели — для IPv4): с адресом IPv6
            # приложение сначала ждало бы соединения, которое не пройдёт, и только потом брало IPv4.
            # Ответ «записей нет» (NOERROR без записей) — и оно сразу идёт по IPv4.
            self.stats["aaaa"] = self.stats.get("aaaa", 0) + 1
            return error_reply(query, q, 0)
        if dom and q["qtype"] in (T_HTTPS, T_SVCB) and q["qclass"] == 1:
            # ECH: ключи ECH браузер берёт из записи HTTPS (Cloudflare включил ECH по умолчанию), и тогда имя сайта в
            # ClientHello зашифровано — правило по доменам его не узнаёт, и сайт идёт по правилам адресов. Для имён из
            # правил по доменам — «записей нет»: браузер открывает сайт без ECH (решение владельца 2026-11-21)
            self.stats["https_rr"] = self.stats.get("https_rr", 0) + 1
            return error_reply(query, q, 0)
        if servers:
            self.stats["own_dns"] = self.stats.get("own_dns", 0) + 1
        return await self._resolve(query, q, route, servers, ip)

    async def _resolve(self, query: bytes, q: dict, route: dict, servers: tuple = (), ip: str = "") -> bytes:
        mark, tcp = int(route.get("mark") or 0), bool(route.get("tcp"))
        # путь у каждого сервера (each, этап 2.3, часть 2в) — только у общих серверов: свой DNS правила спрашивается путём
        # правила (domain_route), все его записи одним
        legs = None if servers else legs_of(route)
        if legs is not None:
            self.stats["each"] = self.stats.get("each", 0) + 1
            if legs:
                mark, tcp = legs[0][1], legs[0][2]
        # Флаги запроса, с которыми ответ сервера разный: рекурсия (RD), без проверки DNSSEC (CD), EDNS и подписи DNSSEC
        # (DO). Они — и в ключе кэша: устройство, которое само проверяет DNSSEC (systemd-resolved с DNSSEC=yes), получало
        # из кэша ответ без подписей, если имя первым спросил телефон без них, и имя у него не открывалось.
        flags = (struct.unpack("!H", query[2:4])[0] & 0x0110, bool(q.get("edns")), bool(q.get("do")))
        # путь в ключе: метка (один путь у всех серверов) или серверы со своими путями — у разных путей ответы разные (CDN
        # по стране), и запрос одного пути не ждёт запроса другого (объединение, Д1)
        key = (mark if legs is None else legs, servers, q["name"], q["qtype"], q["qclass"], flags)
        hit = self.cache.get(key)
        now = time.monotonic()
        if hit and hit[0] > now:
            self.stats["cached"] += 1
            self._tally(False)
            return _for_client(with_ttl(hit[2], hit[3], int(now - hit[1])), query, q)
        # Одинаковый запрос уже в пути — ждать его ответа, а не спрашивать снова (Д1 независимой проверки П31): «мёртвое»
        # имя, которое устройство повторяет раз в секунду-две, держало каждым повтором одно из POOL_SIZE соединений к
        # серверу до срока, и остальные имена всех, кто идёт напрямую, ждали очереди 3–9 с; каждый повтор начинал ещё и
        # проверку пути. Ключ — всё, от чего зависит ответ: ключ кэша (путь, свой DNS правила, имя, тип, класс, флаги
        # запроса) и TCP. ID и регистр букв вопроса у каждого клиента свои (_for_client), размер под UDP — свой (UDPServer).
        wkey = key + (tcp,)
        asking = self.__dict__.setdefault("asking", {})          # тесты собирают Proxy и через __new__
        joins = self.__dict__.setdefault("joins", {})            # задача → её запрос (Asking)
        task = asking.get(wkey)
        if task is None:
            full = self._full(ip)
            if full:
                self.stats["errors"] += 1
                self.stats[full] = self.stats.get(full, 0) + 1
                if full == "inflight_full":
                    self._tally(True)           # client_full — клиент занял свою очередь сам: о сервере это ничего не говорит
                return error_reply(query, q, RC_SERVFAIL)
            self.inflight = self.__dict__.get("inflight", 0) + 1
            rec = Asking(ip)
            self.active.setdefault(ip, {})[rec] = None
            # своя задача, а не задача первого клиента: его отмена (клиент ушёл) не отменяет ответ остальным
            task = asking[wkey] = asyncio.ensure_future(self._lookup(query, q, mark, tcp, servers, key, rec, legs))
            joins[task] = rec
            task.add_done_callback(lambda t: self._asked(wkey, t, rec))
        else:
            # Ждущие не занимают мест MAX_INFLIGHT (повторы не вытесняют другие имена), но и без предела не копятся (Е3):
            # поток тысяч одинаковых запросов к имени без ответа держал каждый в памяти до конца задачи (35 → 191–218 МБ
            # за 30 с). Сверх JOIN_MAX у одной задачи или JOIN_ALL у всех вместе — сразу SERVFAIL, как сверх MAX_INFLIGHT.
            rec = joins.get(task)
            if rec is None:                     # задача уже кончилась (_asked убрал её) — ответ готов, ждать нечего
                rec = Asking()
            if rec.waiting >= JOIN_MAX or self.__dict__.get("followers", 0) >= JOIN_ALL:
                self.stats["errors"] += 1
                self.stats["join_full"] = self.stats.get("join_full", 0) + 1
                self._tally(True)
                return error_reply(query, q, RC_SERVFAIL)
            if rec.seat is not None and ip != rec.ip:
                rec.seat[0].move(rec.seat[1], ip)       # имя ждёт в очереди другого клиента, а у этого место есть
            if task in joins:
                rec.waiting += 1
                self.followers = self.__dict__.get("followers", 0) + 1
            self.stats["joined"] = self.stats.get("joined", 0) + 1
            if time.monotonic() - rec.started >= HEDGE_AFTER:
                self._hedge(rec, query, q, mark, tcp, servers, legs)
        reply = await asyncio.shield(task)
        if reply is None or reply[3] & 0xF == RC_SERVFAIL:
            self.stats["errors"] += 1           # SERVFAIL самих серверов не кэшируется (cache_ttl) и уходит клиенту
            if reply is None:
                return error_reply(query, q, RC_SERVFAIL)
        return _for_client(reply, query, q)

    def _asked(self, wkey: tuple, task, rec: Asking) -> None:
        """Запрос, которого ждали (Д1), кончился: его место свободно, следующий такой же — снова к серверам. rec — из
        замыкания, а не из joins: счёт мест и ждущих возвращается к нулю, что бы ни случилось с joins и asking (SIGHUP)."""
        self.inflight = self.__dict__.get("inflight", 0) - 1
        mine = self.__dict__.setdefault("active", {}).get(rec.ip) or {}
        mine.pop(rec, None)
        if not mine:
            self.active.pop(rec.ip, None)
        self.followers = self.__dict__.get("followers", 0) - rec.waiting
        rec.waiting = 0
        self.__dict__.setdefault("joins", {}).pop(task, None)
        if self.asking.get(wkey) is task:
            self.asking.pop(wkey, None)
        if rec.hedge is not None and not rec.hedge.done():
            rec.hedge.cancel()                  # _first уже отменяет её; здесь — если задачу отменили снаружи
        if not task.cancelled():
            err = task.exception()              # ошибка уже ушла ждавшим; без них asyncio писал бы её в журнал
            # доля имён без ответа (Ч1а.09): имя, ждавшее из-за имён своего же клиента, — не в счёт; SERVFAIL сервера — ответ:
            # сломан сайт
            if not rec.queued and err is None:
                r = task.result()
                self._tally(r is None or (r[3] & 0xF != RC_SERVFAIL and time.monotonic() - rec.started > LATE))

    def _full(self, ip: str) -> str | None:
        """Имя клиента ip не взять: имя счётчика отказа. inflight_full — в пути уже MAX_INFLIGHT имён; client_full — отказ только
        ему: у него в пути PER_CLIENT + PER_CLIENT_WAIT и самое старое — дольше QUEUE_WAIT, а когда занята половина мест, — уже
        PER_CLIENT (вторая половина — тем, у кого в пути мало). None — взять. Срок — чтобы не отказывать всплеску: сотня новых имён
        разом (браузер вернул вкладки, дом за роутером) приходит за миг (без срока — 28 отказов из 100). Больше срок — хуже: поток
        одного клиента копил очередь в 256 имён, и лишние шли ко второму серверу, по рукопожатию TLS на имя (VPS, 1 vCPU)."""
        n, mine = self.__dict__.get("inflight", 0), self.__dict__.setdefault("active", {}).get(ip) or ()
        if n >= MAX_INFLIGHT:
            return "inflight_full"
        if len(mine) >= PER_CLIENT and n >= MAX_INFLIGHT // 2:
            return "client_full"
        if len(mine) >= PER_CLIENT + PER_CLIENT_WAIT and time.monotonic() - next(iter(mine)).started > QUEUE_WAIT:
            return "client_full"
        return None

    def _tally(self, bad: bool) -> None:
        """Имена по минутам (Ч1а.09): [спрошено, без ответа программы или позже LATE]. Не errors: туда идёт и SERVFAIL самих
        серверов DNS (сломанный домен) и всё — за всё время работы."""
        mins, m = self.__dict__.setdefault("mins", {}), int(time.monotonic() // 60)
        x = mins.get(m)
        if x is None:
            for k in [k for k in mins if k <= m - BAD_MINUTES]:
                del mins[k]
            x = mins[m] = [0, 0]
        x[0] += 1
        x[1] += bad

    def _recent(self) -> list[int]:
        """[спрошено, без ответа или поздно] за последние BAD_MINUTES минут."""
        m = int(time.monotonic() // 60)
        got = [x for k, x in self.__dict__.get("mins", {}).items() if k > m - BAD_MINUTES]
        return [sum(x[0] for x in got), sum(x[1] for x in got)]

    def _hedge(self, rec: Asking, query: bytes, q: dict, mark: int, tcp: bool, servers: tuple,
               legs: tuple | None = None) -> None:
        """Вторая попытка запроса rec (Ж1): тем же путём, с той же меткой, на новом соединении (_FRESH) — пока первая
        ещё ждёт ответа шифрованного DNS. Одна на запрос, не больше HEDGE_MAX на путь сразу; места клиентов не занимает.
        Ответ — всем ждущим и в кэш (через _lookup, как ответ первой), и путь отвечает (ok_at). Без ответа — ничего:
        решает первая попытка (проверка пути — как без второй). Обычный DNS без шифрования — без второй
        попытки: потерянный пакет UDP стоит UDP_TIMEOUT, а не ENC_TIMEOUT. У своего DNS правила — тоже, если в нём есть DoH
        или DoT; записи h3:// вторая попытка пропускает (_ask): запрос HTTP/3 идёт в потоке, который отмена не прерывает, и
        в начале блокировки вторые попытки заняли бы потоки до срока. legs — путь у каждого сервера (each): вторая попытка
        идёт по тем же серверам их путями, предел HEDGE_MAX — у такого пути целиком."""
        if rec.hedge is not None or rec.early is None or rec.early.done():
            return                              # уже была, или запрос больше не ждёт серверы
        if rec.seat is not None and rec.queued:
            return                              # ждёт, потому что клиент занял свои места: вторая попытка шла бы мимо предела
        if not self._encrypted(servers):
            return
        hedging = self.__dict__.setdefault("hedging", {})
        hk = mark if legs is None else legs     # путь: метка или серверы со своими путями
        if hedging.get(hk, 0) >= HEDGE_MAX:
            self.stats["hedge_full"] = self.stats.get("hedge_full", 0) + 1
            return
        hedging[hk] = hedging.get(hk, 0) + 1
        self.stats["hedges"] = self.stats.get("hedges", 0) + 1
        seen: dict = {}

        async def run():
            try:
                if legs is None:
                    reply = await self.forward(query, q, mark, tcp, servers)
                else:
                    reply = await self.forward(query, q, mark, tcp, servers, legs=legs, seen=seen)
            finally:
                left = hedging.get(hk, 1) - 1
                if left > 0:
                    hedging[hk] = left
                else:
                    hedging.pop(hk, None)
            if reply is None:
                return
            # путь ответил; решение — в состояние, взятое до ожидания (SIGHUP мог его заменить). У пути с сервером на
            # каждого — у тех путей «напрямую», чей сервер ответил
            if legs is None:
                if self._live(rec.path):
                    self._seen(rec.path, True)
            else:
                for m, ok in seen.items():
                    p = (rec.paths or {}).get(m)
                    if ok and self._live(p):
                        self._seen(p, True)
            if rec.early.done():
                return
            if reply[3] & 0xF == RC_SERVFAIL:
                rec.spare = reply               # ответ, если первая попытка не получит никакого
            else:
                rec.early.set_result(reply)
        tok = _FRESH.set(True)                  # задача берёт копию контекста — с этой отметкой
        try:
            rec.hedge = asyncio.ensure_future(run())
        finally:
            _FRESH.reset(tok)

    @staticmethod
    def _live(p: DirectPath | None) -> bool:
        """Ответ второй попытки (Ж1) отмечает путь отвечающим, только пока он не проверяется: итог проверки решают, как до
        неё, первые попытки и проверки. Иначе при «мигающей» блокировке, где проходит каждый третий запрос, ответы вторых
        попыток засчитывали бы идущую проверку."""
        return p is not None and not _busy(p.probe)

    def _mode(self, server: str, own: bool = False) -> str:
        """Способ сервера: запись — как вписана; общий сервер цифрами — «Шифрование запросов DNS» (cfg encrypt), свой DNS правила
        цифрами (own) — обычный DNS."""
        if own or "://" in server:
            return srv(server)[0]
        return (getattr(self, "cfg", None) or {}).get("encrypt") or "plain"

    def _encrypted(self, servers: tuple) -> bool:
        """Запрос идёт к шифрованному DNS, у которого бывает вторая попытка (Ж1): среди общих серверов или записей своего DNS
        правила есть DoH или DoT."""
        return any(self._mode(s, bool(servers)) in ("doh", "dot")
                   for s in servers or (getattr(self, "cfg", None) or {}).get("upstreams") or ())

    async def _first(self, query: bytes, q: dict, mark: int, tcp: bool, servers: tuple, rec: Asking | None,
                     p: DirectPath | None, legs: tuple | None = None, seen: dict | None = None,
                     paths: dict | None = None) -> bytes | None:
        """forward для _lookup; если повтор начал вторую попытку (Ж1, _hedge) — первый ответ из двух. Вторая попытка
        ничего не задерживает: первая кончилась без ответа — вторая отменяется, дальше как без неё (проверка пути).
        legs, seen, paths — путь у каждого сервера (each): серверы своими путями, seen — ответили ли серверы путей
        «напрямую» первой попытке, paths — состояния этих путей (для второй попытки)."""
        kw = {} if legs is None else {"legs": legs, "seen": seen}
        if rec is None or not self._encrypted(servers):
            return await self.forward(query, q, mark, tcp, servers, **kw)
        rec.early, rec.path, rec.paths = asyncio.get_running_loop().create_future(), p, paths
        main = asyncio.ensure_future(self.forward(query, q, mark, tcp, servers, **kw))
        try:
            await asyncio.wait((main, rec.early), return_when=asyncio.FIRST_COMPLETED)
            got = rec.early.result() if rec.early.done() else None      # ответ второй попытки (не SERVFAIL)
            if main.done():
                reply = main.result()
                if reply is not None and (reply[3] & 0xF != RC_SERVFAIL or got is None):
                    return reply
                rec.won = True                  # ответ — второй попытки (или её SERVFAIL)
                return got or reply or rec.spare
            self.stats["hedge_won"] = self.stats.get("hedge_won", 0) + 1
            rec.won = True
            return got
        finally:
            if not main.done():
                main.cancel()                   # первая так и ждёт (потерянный ответ): её соединение закрывает Pool.run
            if not rec.early.done():
                rec.early.cancel()              # новых вторых попыток не будет
            if rec.hedge is not None and not rec.hedge.done():
                rec.hedge.cancel()

    async def _lookup(self, query: bytes, q: dict, mark: int, tcp: bool, servers: tuple, key: tuple,
                      rec: Asking | None = None, legs: tuple | None = None) -> bytes | None:
        """Ответ на имя для _resolve: общие серверы или свой DNS правила. → ответ сервера (с его ID) или None; ответ с TTL —
        в кэш. rec — запрос, который ждут одинаковые (_resolve): его место и вторая попытка. На пути «напрямую» ответ или
        его отсутствие идёт в состояние пути (DirectPath): «Серверы DNS не отвечают напрямую» на «Сервере». legs — путь у
        каждого сервера (each): в состояние каждого пути «напрямую» — ответили ли его серверы."""
        now = time.monotonic()
        _REC.set(rec)                           # задача своя: отметка — только у этого имени и того, что она начнёт
        if not servers:                         # каким путём имена идут к каждому общему серверу — и к тем, кого не спросят
            for s, m, t in legs if legs is not None else [(s, mark, tcp) for s in (getattr(self, "cfg", None) or {}).get("upstreams") or ()]:
                self._time(s, m, t).names += 1
        if legs is not None:
            # состояния путей «напрямую» среди путей серверов — взятые до ожидания (SIGHUP мог их заменить)
            paths = {m: self._dp(m) for _, m, _ in legs if self.is_direct(m)}
            seen: dict = {}
            reply = await self._first(query, q, mark, tcp, servers, rec, None, legs, seen, paths)
            for m, p in paths.items():
                ok = seen.get(m)
                if ok:                      # сервер этого пути ответил первой попытке
                    self._seen(p, True)
                elif ok is False:           # спросили — не ответил ни один сервер этого пути: проверка пути (П31)
                    self._doubt(p, m, next(t for _, mm, t in legs if mm == m))
        else:
            direct = not servers and self.is_direct(mark)
            p = self._dp(mark) if direct else None
            reply = await self._first(query, q, mark, tcp, servers, rec, p)
            if direct:
                # p — состояние, взятое до ожидания: SIGHUP с новыми серверами за это время заменил его новым, и решение о
                # прежних серверах в новое не пишется
                if reply is not None and not (rec is not None and rec.won and not self._live(p)):
                    self._seen(p, True)
                else:
                    self._doubt(p, mark, tcp)
        if reply is None:
            return None
        try:
            ttl, offs = cache_ttl(reply)
        except (ValueError, struct.error):
            ttl, offs = 0, []
        if ttl > 0:
            old = self.cache.pop(key, None)
            if old:
                self.cache_bytes -= len(old[2])
            while self.cache and (len(self.cache) >= CACHE_MAX or self.cache_bytes + len(reply) > CACHE_BYTES):
                self.cache_bytes -= len(self.cache.pop(next(iter(self.cache)))[2])
            self.cache[key] = (now + ttl, int(now), reply, offs)
            self.cache_bytes += len(reply)
        return reply

    def _direct_seen(self, ok: bool, mark: int = 0) -> None:
        """Ответили ли серверы DNS на пути «напрямую» mark (ответ SERVFAIL — тоже ответ: сервер на связи, сломан сайт).
        ok=False — решение проверки пути, а не одно имя без ответа (П31). У каждого пути своё: адрес системы и второй адрес
        могут выходить через разных провайдеров."""
        self._seen(self._dp(mark), ok)

    @staticmethod
    def _seen(p: DirectPath, ok: bool) -> None:
        if ok:
            p.ok_at = time.time()
        else:
            p.fail_at = time.time()

    def _doubt(self, p: DirectPath, mark: int, tcp: bool) -> None:
        """Имя на пути «напрямую» осталось без ответа общих серверов DNS. Это ещё не «не отвечают» (П31): одно имя
        резолвер может разбирать дольше срока, пакет UDP — потеряться. Путь проверяется в фоне (одна проверка на путь,
        сколько бы имён ни ждали) — для строки «Серверы DNS не отвечают напрямую» на «Сервере»: недавно не прошла — имена
        по-прежнему без ответа, новая не нужна (все имена идут к серверам DNS, и первое же, что получит ответ, вернёт
        «отвечают»)."""
        if _busy(p.probe):
            return
        if p.fail_at > p.ok_at and time.time() - p.fail_at < DIRECT_RETRY:
            p.fail_at = time.time()
            return
        self.stats["checks"] = self.stats.get("checks", 0) + 1
        self._start_check(p, mark, tcp)

    def _start_check(self, p: DirectPath, mark: int, tcp: bool) -> None:
        started, order = time.time(), self._order(mark, ())    # серверы — те, о ком был вопрос (SIGHUP мог их сменить)

        async def run():
            ok = await self._check(mark, tcp, order)
            if ok and p.fail_at <= p.ok_at:
                self.stats["checks_ok"] = self.stats.get("checks_ok", 0) + 1     # ложная тревога, которой не стало
            # пока шла проверка, другое имя этого пути получило ответ общих серверов — путь работает
            self._seen(p, ok or p.ok_at >= started)
        p.probe = asyncio.get_running_loop().create_task(run())

    async def _check(self, mark: int, tcp: bool, order: list | None = None) -> bool:
        """Проверка пути mark (П31): контрольный запрос (check_query) всем общим серверам из настроек сразу (order — их
        список на момент вопроса), шифрованием из настроек, каждому на своём новом соединении (_CHECKING). Ответил хоть
        один (SERVFAIL — тоже ответ: сервер на связи) — True; не ответил никто за CHECK_TIMEOUT — False. Запросы проверки
        не занимают места клиентов (MAX_INFLIGHT) и не ждут их очереди. Ошибка внутри — False: проверка не роняет цикл.
        У пути с сервером на каждого (each, этап 2.3, часть 2в) путь «напрямую» проверяется так же — всеми серверами: его
        «не отвечают» — о пути, общем у всех клиентов с этой меткой. Записи своего DNS правила проверка не спрашивает (их
        проверку и свои потоки HTTP/3 для неё часть 2в убрала: путь у сервера их не понадобился)."""
        query = check_query()
        cq = parse_query(query)
        tasks = []
        tok = _CHECKING.set(True)                        # задачи ниже берут копию контекста — с этой отметкой
        try:
            tasks = [asyncio.ensure_future(self._ask(query, cq, mark, tcp, (), s))
                     for s in (self._order(mark, ()) if order is None else order)]
        finally:
            _CHECKING.reset(tok)
        try:
            for fut in asyncio.as_completed(tasks, timeout=CHECK_TIMEOUT):
                try:
                    if await fut is not None:
                        return True
                except Exception:  # noqa: BLE001
                    pass
            return False
        except asyncio.TimeoutError:
            return False
        finally:
            for t in tasks:
                t.cancel()

    async def forward(self, query: bytes, q: dict, mark: int, tcp: bool, servers: tuple = (),
                      legs: tuple | None = None, seen: dict | None = None) -> bytes | None:
        """Запрос к серверам по очереди: первый, кто ответил по делу, — ответ. Без servers — общие серверы, servers — свой DNS
        правила: каждый своим способом (_mode). Все, кто ответил, ответили SERVFAIL, — этот ответ (серверы на связи, не разрешилось само имя);
        None — не ответил никто. legs — путь у каждого сервера (each, этап 2.3, часть 2в): только эти общие серверы, каждый
        своим путём (mark, tcp — не нужны); seen — {метка пути «напрямую»: ответил ли хоть один его сервер} у спрошенных.
        Соединения к серверу заняты дольше QUEUE_WAIT (Busy, Ч1а.06) — к следующему, а к этому — последним и уже без спешки:
        следующий мог не ответить. Спешить незачем, когда все следующие — в конце очереди (молчат)."""
        servfail = refused = None
        asks = [(s, mark, tcp) for s in self._order(mark, servers)] if legs is None else list(self._order_legs(legs))
        self._recheck(asks, servers)
        sts, first, i = self.__dict__.get("sstates") or {}, len(asks), 0
        while i < len(asks):
            server, m, t = asks[i]
            i += 1
            tok = _HURRY.set(any(not ((x := sts.get((bool(servers), s, mm))) and x.last) for s, mm, _ in asks[i:first]))
            try:
                # молчащий сервер проверяется (вариант В), только если в очереди есть кто-то после него: последнему уходить
                # некуда
                reply = await self._ask(query, q, m, t, servers, server, more=i < len(asks))
            except Busy:
                self.stats["busy"] = self.stats.get("busy", 0) + 1
                asks.append((server, m, t))
                continue
            finally:
                _HURRY.reset(tok)
            if seen is not None and self.is_direct(m):
                seen[m] = bool(seen.get(m)) or reply is not None
            if reply is None:
                continue
            if reply[3] & 0xF == RC_SERVFAIL:
                servfail = reply
                continue                                              # спросим следующий сервер
            if reply[3] & 0xF == RC_REFUSED and i < len(asks) and await self._refuses((bool(servers), server, m), t):
                refused = reply
                continue
            return reply
        return servfail or refused

    def _order(self, mark: int, servers: tuple) -> list:
        """Кого спрашивать: servers (свой DNS правила) или общие серверы из настроек — по порядку, а те, что не ответили
        своей проверке на этом пути (вариант В), — последними, между собой как вписаны (молчат все — порядок как вписан).
        Раньше так было только у своего DNS: запись без ответа — на минуту последней после любого имени без ответа (П30,
        ENTRY_DOWN), и одно медленное имя её сдвигало."""
        order = list(servers or self.cfg.get("upstreams") or [])
        sts = self.__dict__.get("sstates")
        if sts:
            own = bool(servers)
            order.sort(key=lambda e: bool((x := sts.get((own, e, mark))) and x.last))
        return order

    def _order_legs(self, legs: tuple) -> tuple:
        """Путь у каждого сервера (each): тем же правилом — не ответившие своей проверке своим путём — последними (порядок
        legs, а не настроек: панель кладёт туда только тех, кого спрашивать, временный блок уже кончил список)."""
        sts = self.__dict__.get("sstates")
        if not sts:
            return legs
        return tuple(sorted(legs, key=lambda x: bool((st := sts.get((False, x[0], x[1]))) and st.last)))

    # ---- молчащий сервер (вариант В, этап 2.3, часть 2д)
    def _answered(self, key: tuple) -> None:
        """Сервер ответил (имени, второй попытке, проверке; SERVFAIL — тоже ответ): в конце очереди — на место сразу."""
        st = (self.__dict__.get("sstates") or {}).get(key)
        if st is None:
            return
        st.ok_at, st.refuses = time.monotonic(), False
        if st.last:
            st.last = False
            self.stats["srv_back"] = self.stats.get("srv_back", 0) + 1

    def _server_failed(self, key: tuple, tcp: bool) -> None:
        """Сервер не ответил на имя (или ждёт его дольше CHECK_EARLY): проверка его самого — одна на сервер и путь, сколько
        бы имён ни ждали; следующая — не раньше SERVER_RECHECK, пока он в конце очереди, и CHECK_AGAIN, пока на месте (прошлая
        прошла). Из проверки (_CHECKING) — никогда: она не порождает проверок."""
        if _CHECKING.get():
            return
        sts = self.__dict__.setdefault("sstates", {})
        st = sts.get(key)
        if st is None:
            st = sts[key] = ServerState()
        now = time.monotonic()
        if _busy(st.probe) or now - st.checked < (SERVER_RECHECK if st.last else CHECK_AGAIN):
            return
        st.checked = now
        self.stats["srv_checks"] = self.stats.get("srv_checks", 0) + 1

        async def run():
            got = await self._server_check(key, tcp)
            if got is not None and st.refuses and got[3] & 0xF == RC_REFUSED and st.ok_at < now:
                return                           # отказывает по-прежнему
            if got is not None or st.ok_at >= now:       # пока шла проверка, он ответил имени — на связи
                self._answered(key)
                return
            st.refuses = False                   # не отказывает — молчит
            self._to_end(st)
        st.probe = asyncio.get_running_loop().create_task(run())

    def _to_end(self, st: ServerState) -> None:
        """Сервер — в конец очереди своего пути."""
        self.stats["srv_failed"] = self.stats.get("srv_failed", 0) + 1
        if not st.last:
            st.last, st.since = True, time.time()
            self.stats["srv_last"] = self.stats.get("srv_last", 0) + 1

    async def _refuses(self, key: tuple, tcp: bool) -> bool:
        """Сервер отказал имени (REFUSED), а после него есть кого спросить: отказывает ли он этому пути во всём (Ю2.09). DNS провайдера
        чужим не служит: имя, пришедшее к нему через выход, видит чужой адрес и отказ, и у клиентов этого выхода не открывалось ничего,
        хотя следующий сервер отвечает. Так же запрещают имя и фильтры рекламы, и их запрет обходить нельзя, — поэтому решает
        контрольный запрос: отказал и ему, а другим именам этим путём за REFUSE_FRESH не ответил ни разу — в конец очереди. Имя, с
        которого началось, ждёт этой проверки: один вопрос к живому серверу."""
        if _CHECKING.get() or time.monotonic() - self.__dict__.setdefault("served", {}).get(key, -1e9) < REFUSE_FRESH:
            return False
        sts = self.__dict__.setdefault("sstates", {})
        st = sts.get(key)
        if st is None:
            st = sts[key] = ServerState()
        if st.refuses:
            return True
        if not _busy(st.asked):
            async def run():
                got = await self._server_check(key, tcp)
                if got is not None and got[3] & 0xF == RC_REFUSED:
                    st.refuses, st.checked = True, time.monotonic()
                    self._to_end(st)
                elif got is not None:
                    self.served[key] = time.monotonic()     # служит: отказ был о самом имени
            st.asked = asyncio.get_running_loop().create_task(run())
        await asyncio.shield(st.asked)
        return st.refuses

    def _recheck(self, asks, servers: tuple) -> None:
        """Сервер в конце очереди, на чьём пути спрашивают имя, — снова проверка (не чаще SERVER_RECHECK): иначе его не
        спросит никто, пока отвечают другие, и выбранный первым сервер не вернулся бы."""
        sts = self.__dict__.get("sstates")
        if not sts:
            return
        own = bool(servers)
        for s, m, t in asks:
            st = sts.get((own, s, m))
            if st is not None and st.last:
                self._server_failed((own, s, m), t)

    async def _server_check(self, key: tuple, tcp: bool) -> bytes | None:
        """Проверка одного сервера на одном пути: контрольный запрос (check_query, «. NS» — его любой резолвер отвечает из
        кэша) на новом соединении (_CHECKING: мимо пула и его очереди, обычный DNS — второй попыткой, обрезанный ответ —
        ответ), тем же путём и тем же способом, что имена: общий — шифрованием из настроек, запись своего DNS — как вписана
        (и HTTP/3: в своих потоках, на своём соединении — dohttp.run_h3(own=True), поток кончается сроком). Ответ за
        CHECK_TIMEOUT (SERVFAIL — тоже) — он сам; нет его — None."""
        own, entry, mark = key
        query = check_query()
        tok = _CHECKING.set(True)                        # задача ниже берёт копию контекста — с этой отметкой
        try:
            task = asyncio.ensure_future(self._ask(query, parse_query(query), mark, tcp, (entry,) if own else (), entry))
        finally:
            _CHECKING.reset(tok)
        try:
            return await asyncio.wait_for(task, CHECK_TIMEOUT)
        except Exception:  # noqa: BLE001  — срок, ошибка внутри: не ответил (проверка не роняет цикл)
            return None

    def _last_view(self) -> list:
        """Для строки на «Сервере»: серверы в конце очереди своего пути, раньше которых правда отвечает кто-то
        (вариант В) — [[своя запись?, сервер, метка, с какого времени (time.time)], …]. Молчат все серверы списка (порядок
        как вписан) — его там нет; путь, где давно не спрашивали (не проверялся LAST_FRESH), — тоже. Кто «после» —
        по порядку настроек (общие) или записей правил (свой DNS); у пути с сервером на каждого остальные серверы на этом
        пути могут быть не спрошены вовсе — они не «в конце»."""
        sts = self.__dict__.get("sstates") or {}
        now = time.monotonic()
        ups = list(self.cfg.get("upstreams") or [])
        rules = [list(r[2] or ()) for rs in ((self.dom or {}).get("policies") or {}).values() for r in rs or ()
                 if isinstance(r, (list, tuple)) and len(r) >= 3]
        out, said = [], set()
        for (own, e, m), st in sts.items():
            if not st.last or now - st.checked > LAST_FRESH:
                continue
            name = shown_as(self.cfg, e)
            for lst in (rules if own else [ups]):
                live = [a for a in lst if not ((x := sts.get((own, a, m))) and x.last)]
                if e in lst and any(lst.index(a) > lst.index(e) for a in live) and name not in {shown_as(self.cfg, a) for a in live}:
                    # другой адрес того же имени отвечает — отвечает сам сервер (Ю2.02): говорить не о чем
                    if (own, name, m) not in said:
                        said.add((own, name, m))
                        out.append([own, name, m, st.since, *([True] if st.refuses else [])])
                    break
        return out

    async def _ask(self, query: bytes, q: dict, mark: int, tcp: bool, servers: tuple, server: str,
                   more: bool = False) -> bytes | None:
        """Один сервер для forward и проверки пути: ответ (SERVFAIL тоже) или None — не ответил. more — после него в очереди
        есть кто-то ещё: не ответил (или ждёт дольше CHECK_EARLY) — проверка его самого (вариант В, _server_failed)."""
        entry = server
        mode = self._mode(server, bool(servers))
        key = (bool(servers), entry, mark)
        if mode == "doh3" and _FRESH.get():
            return None         # вторая попытка (Ж1) — без HTTP/3: его поток отмена не прерывает (_hedge)
        if mode != "plain" and not srv(server)[1]:
            # имя сервиса без адреса: у своего DNS правила (путь через выход, «Напрямую — адрес») адрес — этим же путём; у общего
            # сервера — не нашла панель: спросить не у кого, кроме этих же серверов (#96, замкнутый круг)
            addr = await self._name_addr(srv(server)[2], mark, tcp) if servers else None
            if not addr:
                self._fail(server, "no address")
                if more:
                    self._server_failed(key, tcp)
                return None
            server = server + "#" + addr
        if srv(server)[1] in self.self_addrs:
            return None         # сервер = адрес этого DNS (или имя с таким адресом): спрашивал бы сам себя (Г20 проверки 1.23.0)
        qid = secrets.randbelow(65536)       # ID запроса — непредсказуемый (не вихрь Мерсенна)
        out = struct.pack("!H", qid) + query[2:]
        checking = _CHECKING.get()
        # шифрованный сервер не ответил имени за CHECK_EARLY — его проверка уже сейчас, а не после срока имени (5–10 с):
        # иначе все новые имена этого окна ждут молчащий сервер (вариант В). Ответит — проверка одна на SERVER_RECHECK
        early, began, opened = None, time.monotonic(), []
        _OPENED.set(opened)
        if more and CHECK_EARLY is not None and not checking and mode in ("dot", "doh", "doh3"):
            early = asyncio.get_running_loop().call_later(CHECK_EARLY, self._server_failed, key, tcp)
        try:
            if mode in ("dot", "doh", "doh3"):
                reply = await asyncio.wait_for(self._enc(out, server, mark, mode), ENC_TIMEOUT * 2)
            elif tcp:                                            # путь через SOCKS5: UDP там часто не проходит
                reply = await self._seated(server, mark, lambda: self._tcp(out, server, mark))
            else:
                reply = await self._seated(server, mark, lambda: self._udp(out, server, mark))
                if reply is None and checking:
                    reply = await self._udp(out, server, mark)   # проверка пути: один потерянный пакет — ещё не «молчит»
                if reply is None:
                    # не ответил по UDP — следующий сервер, а не тот же по TCP (UDP 2 с + TCP 5 с на каждый
                    # молчащий сервер держали имена клиентов до 14 с; проверка 1.25.0, А13)
                    self._fail(server, "timeout")
                    if more:
                        self._server_failed(key, tcp)
                    return None
                if struct.unpack("!H", reply[2:4])[0] & 0x0200 and not checking:
                    reply = await self._tcp(out, server, mark)   # ответ не поместился в UDP — по TCP, как у всех
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ssl.SSLError,
                ValueError, IndexError, struct.error) as e:
            self._fail(server, e)
            if more:
                self._server_failed(key, tcp)
            return None
        finally:
            if early is not None:
                early.cancel()
        if not reply or len(reply) < 12 or struct.unpack("!H", reply[:2])[0] != qid \
                or reply[12:q["qend"]].lower() != query[12:q["qend"]].lower():
            self._fail(server, "bad answer")
            if more:
                self._server_failed(key, tcp)
            return None
        if reply[3] & 0xF != RC_SERVFAIL:
            self.last_ok = time.time()
        if not servers and not checking and not _FRESH.get():
            t = self._time(entry, mark, tcp)
            if opened:
                t.ok_at = time.monotonic()   # на связи; а сколько отвечает — не сказать: в этом времени и рукопожатие TLS (Ю2.12)
            else:
                t.answered(time.monotonic() - began)
        rc = reply[3] & 0xF
        if rc in (0, RC_NXDOMAIN) and not checking and not _TIMING.get():
            self.__dict__.setdefault("served", {})[key] = time.monotonic()      # именам этим путём отвечает (_refuses)
        st = (self.__dict__.get("sstates") or {}).get(key)
        if rc != RC_REFUSED or st is None or not st.refuses:
            self._answered(key)              # ответил (SERVFAIL — тоже: сервер на связи) — в конце очереди он больше не нужен
        return reply

    async def _seated(self, server: str, mark: int, work, n: int = PLAIN_SEATS):
        """Запрос без пула соединений (обычный DNS, HTTP/3) — на месте клиента у этого сервера (Seats): предел — только на
        клиента. Проверки и вторые попытки мест не занимают и очереди не ждут, как и с пулом."""
        if _CHECKING.get() or _FRESH.get():
            return await work()
        seats = self.__dict__.setdefault("seats", {})
        s = seats.get((server, mark))
        if s is None:
            s = seats[(server, mark)] = Seats(n, min(PER_CLIENT, n // 2))
        return await s.run(work)

    async def _name_addr(self, name: str, mark: int, tcp: bool) -> str | None:
        """Адрес имени шифрованного сервиса DNS для пути mark — тем же путём (через выход — через выход, «Напрямую —
        адрес» — с этого адреса): у общих серверов DNS из настроек. На пути «Напрямую — адрес» (А11), если они не
        ответили, — у общих серверов без шифрования: с адреса системы так же спрашивает резолвер сервера, через который имя
        ищет панель; сертификат сервиса всё равно проверяется по имени. Кэш по (путь, имя) на TTL ответа
        (NAME_TTL_MIN…NAME_TTL_MAX); не нашёлся — None на NAME_FAIL, чтобы запросы клиентов не ждали его каждый раз, а
        этим путём адрес искался снова.
        Поиск — один на (путь, имя), сколько бы имён правила ни ждали (Ч1а.04): у каждого был свой, и при молчащих общих
        серверах 150 имён держали 150 мест и соединений. Срок адреса вышел — прежний отвечает, пока ищется новый, и остаётся,
        если тот не нашёлся (одна неудача забывала рабочий адрес, и имена правила минуту получали отказ). Проверка сервера
        (_CHECKING, срок 5 с) к чужому поиску не присоединяется: он дольше, и живой сервер ушёл бы в конец очереди."""
        cache = self.__dict__.setdefault("names", {})
        now = time.monotonic()
        key = (mark, name)
        hit = cache.get(key)
        if hit and hit[1] > now:
            return hit[0]
        old = hit[0] if hit and hit[0] and now - hit[1] < NAME_TTL_MAX else None
        if _CHECKING.get():
            return old or await self._find_name(name, mark, tcp, cache)
        finding = self.__dict__.setdefault("finding", {})
        task = finding.get(key)
        if task is None:
            # своя задача: ушёл первый ждавший — остальным адрес всё равно найдётся
            task = finding[key] = asyncio.ensure_future(self._find_name(name, mark, tcp, cache))

            def done(t):
                if finding.get(key) is t:
                    del finding[key]
                if not t.cancelled():
                    t.exception()
            task.add_done_callback(done)
        return old or await asyncio.shield(task)

    async def _find_name(self, name: str, mark: int, tcp: bool, cache: dict) -> str | None:
        """Поиск адреса имени сервиса DNS для _name_addr; нашёлся или нет — в cache (взят до поиска: SIGHUP мог его заменить)."""
        ip, ttl = None, NAME_FAIL
        cfg = getattr(self, "cfg", None) or {}
        tries = [()]                                     # общие серверы, каждый своим способом
        if mark and self.is_direct(mark):
            digits = tuple(s for s in cfg.get("upstreams") or () if "://" not in s)
            if digits and (cfg.get("encrypt") or "plain") != "plain":
                if _busy(self._dp(mark).probe):
                    tries = []      # этим путём проверяются (П31: проверка — секунды) — не ждать их снова
                tries.append(digits)     # те же серверы, обычным DNS; запись с именем без шифрования не спрашивается никогда
            # без шифрования в настройках (или одни записи с именем) заменить их нечем — спрашиваются и во время проверки: иначе не спрошен никто, а «не
            # нашёлся» помнится минуту, и от одного соседа с мёртвыми именами сайты правила не открывались ни у кого (Ш3.09)
        got = []
        try:
            query = a_query(name)
            for servers in tries:
                reply = await self.forward(query, parse_query(query), mark, tcp, servers)
                got = answer_v4(reply) if reply and reply[3] & 0xF == 0 else []
                if got:
                    break
        except (ValueError, UnicodeError, struct.error, IndexError, TypeError):
            got = []
        hit = cache.get((mark, name))
        if got:
            ip, ttl = got[0][0], max(NAME_TTL_MIN, min(int(got[0][1]), NAME_TTL_MAX))
        elif hit:
            ip = hit[0]                         # не нашёлся — прежний остаётся, следующий поиск — через NAME_FAIL
        if len(cache) >= NAMES_MAX:
            cache.clear()
        cache[(mark, name)] = (ip, time.monotonic() + ttl)
        return ip

    def _fail(self, server: str, e) -> None:
        if _TIMING.get():
            return
        if isinstance(e, asyncio.TimeoutError):
            e = "timeout"
        elif isinstance(e, ssl.SSLCertVerificationError):
            e = f"certificate: {e.verify_message}"
        self.last_error, self.last_error_at = f"{bare(server)}: {e}"[:200], time.time()

    async def _enc(self, msg: bytes, server: str, mark: int, mode: str) -> bytes:
        """Запрос по DoT или DoH (HTTP/2 или HTTP/1.1; doh3 — HTTP/3) через пул соединений этого пути и сервера. server —
        адрес общего сервера (способ — mode из настроек) или запись (адрес, имя, порт и путь — из неё)."""
        if mode == "doh3":
            return await self._seated(server, mark, lambda: self._h3(msg, server, mark), H3_SEATS)
        key = (mode, mark, server)
        pool = self.pools.get(key)
        if pool is None:
            kind, ip, name, port, path = srv(server)
            if kind == "plain":                     # общий сервер: просто адрес
                ip, name, port, path = server, KNOWN_NAMES.get(server, server), None, "/dns-query"
            if not ip:
                raise OSError("no address")         # имя не разобралось в панели
            if self.cfg.get("upstream_port") or port is None:      # upstream_port — только в тестах
                port = self.up_port if self.cfg.get("upstream_port") else (DOH_PORT if mode == "doh" else DOT_PORT)
            server_ip = ip

            async def open_conn():
                loop = asyncio.get_running_loop()
                s = self._sock(socket.SOCK_STREAM, mark)
                try:
                    await asyncio.wait_for(loop.sock_connect(s, (server_ip, port)), ENC_TIMEOUT)
                except BaseException:
                    s.close()
                    raise
                # Дальше сокет — у транспорта asyncio, и закрывает его только транспорт (Д10 независимой проверки П31).
                # Отмена сразу после рукопожатия TLS закрывает соединение «вежливо» — ждёт ответа сервера до 30 с; сокет,
                # закрытый здесь, освобождал номер дескриптора, который транспорт ещё держит, и до 30 с не открывался ни
                # один новый сокет с этим номером («File descriptor N is used by transport»): проверка пути ложно не
                # проходила. С Python 3.12 open_connection отдаёт сокет транспорту до первого
                # ожидания, так что отмена сокет без хозяина не оставит.
                r, w = await asyncio.wait_for(asyncio.open_connection(
                    sock=s, ssl=self.ctx_doh if mode == "doh" else self.ctx, server_hostname=name), ENC_TIMEOUT)
                c = Conn(r, w)
                try:
                    if mode == "doh" and w.get_extra_info("ssl_object").selected_alpn_protocol() == "h2":
                        c.h2 = dohttp.H2()               # сервер выбрал HTTP/2: начало соединения и свои настройки
                        w.write(dohttp.H2_PREFACE)
                        await w.drain()
                except BaseException:
                    c.close()                            # и здесь — через транспорт
                    raise
                return c
            pool = self.pools[key] = Pool(open_conn)
            dflt = DOH_PORT if mode == "doh" else DOT_PORT
            pool.host, pool.path = (name if port == dflt or self.cfg.get("upstream_port") else f"{name}:{port}"), path
        if mode == "dot":
            def fn(c):
                return asyncio.wait_for(dot_query(c, msg), ENC_TIMEOUT)
        else:
            def fn(c):
                return asyncio.wait_for(doh_query(c, msg, pool.host, pool.path), ENC_TIMEOUT)
        # проверка пути — на своём новом соединении, не в очереди за медленными именами (П31); вторая попытка (Ж1) — тоже:
        # соединение пула, на котором потерялся ответ, держит первая попытка
        return await (pool.once(fn) if _CHECKING.get() or _FRESH.get() else pool.run(fn))

    async def _h3(self, msg: bytes, server: str, mark: int) -> bytes:
        """Запрос DoH по HTTP/3 («h3://…» — только запись своего DNS правила): QUIC из OpenSSL в своих потоках
        (dohttp.H3Pool), сокет UDP — с меткой пути, как у остальных запросов. OpenSSL без QUIC — запись не отвечает
        (спрашивается следующая). Второй попытки (Ж1) у HTTP/3 нет (_ask), проверка пути (П31) записи правил не спрашивает;
        проверка самой записи, не ответившей имени (вариант В, _server_check), — на своём новом соединении в своих потоках
        (run_h3 own): поток кончается её сроком (CHECK_TIMEOUT), а не висит после отмены."""
        key = (mark, server)
        pool = self.__dict__.setdefault("h3pools", {}).get(key)
        if pool is None:
            _, ip, name, port, path = srv(server)
            if not ip:
                raise OSError("no address")
            if not dohttp.h3_supported():
                raise OSError("HTTP/3: OpenSSL without QUIC")
            if self.cfg.get("upstream_port"):                       # только в тестах
                port = self.up_port
            pool = self.h3pools[key] = dohttp.H3Pool(lambda: self._sock(socket.SOCK_DGRAM, mark), ip, port, name,
                                                     POOL_SIZE, POOL_IDLE, self.cfg.get("ca_file") or None)
            pool.host = name if port == DOH_PORT or self.cfg.get("upstream_port") else f"{name}:{port}"
            pool.path = path
        if _CHECKING.get():
            return await dohttp.run_h3(pool, msg, pool.host, pool.path, CHECK_TIMEOUT, own=True)
        return await dohttp.run_h3(pool, msg, pool.host, pool.path, ENC_TIMEOUT)

    @staticmethod
    def _sock(kind: int, mark: int) -> socket.socket:
        s = socket.socket(socket.AF_INET, kind)
        if mark:
            s.setsockopt(socket.SOL_SOCKET, SO_MARK, mark)
        if kind == socket.SOCK_STREAM:
            # без алгоритма Нейгла: после ответа HTTP/2 пишется маленький WINDOW_UPDATE, и следующий запрос на соединении
            # ждал подтверждения сервера — +40–150 мс на каждое имя (П3 полной проверки 1.25.0)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.setblocking(False)
        return s

    async def _udp(self, msg: bytes, server: str, mark: int) -> bytes | None:
        loop = asyncio.get_running_loop()
        s = self._sock(socket.SOCK_DGRAM, mark)
        try:
            await loop.sock_connect(s, (server, self.up_port))
            await loop.sock_sendall(s, msg)
            try:
                return await asyncio.wait_for(loop.sock_recv(s, 65535), UDP_TIMEOUT)
            except asyncio.TimeoutError:
                return None
        finally:
            s.close()

    async def _tcp(self, msg: bytes, server: str, mark: int) -> bytes | None:
        loop = asyncio.get_running_loop()
        s = self._sock(socket.SOCK_STREAM, mark)
        try:
            await asyncio.wait_for(loop.sock_connect(s, (server, self.up_port)), TCP_TIMEOUT)
            await loop.sock_sendall(s, struct.pack("!H", len(msg)) + msg)
            data = b""
            while len(data) < 2 or len(data) < 2 + struct.unpack("!H", data[:2])[0]:
                chunk = await asyncio.wait_for(loop.sock_recv(s, 65535), TCP_TIMEOUT)
                if not chunk:
                    return None
                data += chunk
            return data[2:2 + struct.unpack("!H", data[:2])[0]]
        finally:
            s.close()

    # ---- время ответа общих серверов для «Сервера» (#96)
    def _time(self, server: str, mark: int, tcp: bool) -> ServerTimes:
        times = self.__dict__.setdefault("times", {})          # тесты собирают Proxy и через __new__
        key = (shown_as(self.cfg, server), mark)
        t = times.get(key)
        if t is None:
            t = times[key] = ServerTimes()
        t.tcp = tcp
        return t

    @staticmethod
    def _plan_ways(cfg: dict) -> dict:
        """Пути к общим серверам по настройкам: {сервер, как вписан: {(метка, tcp): у скольких путей клиентов он такой}} — у клиентов,
        протоколов и правил по доменам без своего DNS (у правил — 0: ими идёт только часть имён). Заблокированного пути нет."""
        ups, out = cfg.get("upstreams") or (), {}
        nets = [n.get("route") for n in (cfg.get("nets") or {}).values()]
        plan = [(r, 1) for r in [cfg.get("default"), *(cfg.get("routes") or {}).values(), *nets] if r]
        for rules in ((cfg.get("dom") or {}).get("policies") or {}).values():
            plan += [(r[1], 0) for r in rules or () if isinstance(r, (list, tuple)) and len(r) >= 2 and r[1]
                     and not (len(r) >= 3 and r[2])]
        for r, n in plan:
            legs = legs_of(r)
            for s, m, tcp in legs if legs is not None else [(s, int(r.get("mark") or 0), bool(r.get("tcp"))) for s in ups]:
                got = out.setdefault(shown_as(cfg, s), {})
                got[(m, tcp)] = got.get((m, tcp), 0) + n
        return out

    def _main_ways(self) -> list:
        """[(общий сервер, как вписан, метка | None, tcp, [его записи — по одной на адрес])] — у каждого путь, которым к нему идёт
        больше всего имён; имён ещё не было — самый частый
        путь клиентов по настройкам; все в блоке — None: такой сервер не спрашивается (мимо правил не уходит ничего)."""
        out, times, by = [], self.__dict__.get("times") or {}, {}
        for s in self.cfg.get("upstreams") or ():
            by.setdefault(shown_as(self.cfg, s), []).append(s)
        for s, addrs in by.items():
            plan = (self.__dict__.get("ways") or {}).get(s) or {}
            used = {w: t.names for w in plan if (t := times.get((s, w[0]))) and t.names}
            best = max(used or plan, key=(used or plan).get, default=(None, False))
            out.append((s, *best, addrs))
        return out

    def _times_view(self) -> list:
        """Для «Сервера»: [[сервер, метка, мс | None, не отвечает], …] по порядку настроек; отказывает (Ю2.09) — ещё и True в конце.
        Адресов у имени два — «не отвечает», когда молчат оба."""
        out = []
        for s, m, _, addrs in self._main_ways():
            t = (self.__dict__.get("times") or {}).get((s, m))
            sts = [(self.__dict__.get("sstates") or {}).get((False, a, m)) for a in addrs]
            ms = t.ms() if t else None
            no = all(x and x.refuses for x in sts)
            down = bool(t and t.fail_at > t.ok_at or all(x and x.last for x in sts))
            out.append([s, m, None if down or ms is None else round(ms, 1), down, *([True] if no else [])])
        return out

    def _watched(self) -> bool:
        """Вкладка «Сервер» открыта (панель трогает файл watch)."""
        p = self.cfg.get("watch")
        try:
            return bool(p) and abs(time.time() - os.stat(p).st_mtime) < WATCH_FRESH
        except OSError:
            return False

    async def _times_ask(self) -> None:
        """Спросить общие серверы, от которых давно нет ответа именам: контрольный запрос дважды — первый открывает соединение, время —
        у второго; не ответил — ещё раз (один потерянный пакет — не «не отвечает»). Тем же путём и способом, что имена; ошибок и
        проверок не порождает."""
        _TIMING.set(True)
        query, now = check_query(), time.monotonic()
        cq = parse_query(query)

        async def one(mark: int, tcp: bool, addrs: list):
            async def once(server: str) -> bool:
                try:
                    return await asyncio.wait_for(self._ask(query, cq, mark, tcp, (), server), CHECK_TIMEOUT) is not None
                except (OSError, asyncio.TimeoutError, ValueError):
                    return False
            t = self._time(addrs[0], mark, tcp)
            order = [a for a in self._order(mark, ()) if a in addrs]        # адреса имени: молчащий — последним
            for _ in range(2):
                got = await asyncio.gather(*(once(a) for a in order))       # сразу все: «не отвечает» — за тот же срок, что у одного
                if any(got):
                    await once(order[got.index(True)])      # первый мог открыть соединение: время — у второго
                    return
            if t.ok_at < now:                       # пока спрашивали, он ответил имени — на связи
                t.fail_at = time.monotonic()

        def quiet(t: ServerTimes) -> bool:      # давно не слышно, или отвечает, но только на новых соединениях: времени ещё нет
            return now - max(t.ok_at, t.fail_at) > ASK_AFTER or t.ok_at > t.fail_at and t.ms() is None
        todo = [(m, tcp, addrs) for _, m, tcp, addrs in self._main_ways() if m is not None and quiet(self._time(addrs[0], m, tcp))]
        await asyncio.gather(*(one(*x) for x in todo), return_exceptions=True)

    def _watch(self) -> None:
        """Раз в секунду (beat_loop): вкладка «Сервер» открыта — серверы без свежего ответа спросить, счётчики — в файл чаще."""
        if not self._watched():
            return
        if not _busy(self.__dict__.get("_timing")):
            self._timing = asyncio.get_running_loop().create_task(self._times_ask())
        self._write_stats()

    # ---- где слушать (этап 2.4, часть 2б)
    async def reload(self, read: bool = True) -> None:
        """SIGHUP: перечитать настройки (load) и набор адресов (sync_listeners). read=False — настройки мог уже перечитать первый
        вопрос после сигнала (fresh): второй раз — незачем."""
        self.stale = self.stale or read
        if self.fresh():
            await self.sync_listeners()

    async def sync_listeners(self) -> None:
        """Адреса из настроек — без перезапуска (как у посредника, sniproxy Sniffer.sync_listeners): новые открываются,
        убранные закрываются, остальные не трогаются — их клиенты ничего не замечают (выключили сервер одного протокола в
        режиме хоста). Не открылся — снова через секунду, прежние работают."""
        lock = self.__dict__.setdefault("_listen_lock", asyncio.Lock())
        ls = self.__dict__.setdefault("listeners", {})          # адрес → (UDP, сервер TCP, порт)
        errs = self.__dict__.setdefault("listen_err", {})
        loop = asyncio.get_running_loop()
        async with lock:
            want, port = listen_list(self.cfg), int(self.cfg.get("port") or PORT)
            for h in [h for h, x in ls.items() if h not in want or x[2] != port]:
                udp, server, p = ls.pop(h)
                udp.close()
                server.close()
                print(f"dnsproxy: stopped listening on {h}:{p}", flush=True)
            for h in [h for h in errs if h not in want]:
                errs.pop(h, None)
            for h in want:
                if h in ls:
                    continue
                us = ts = udp = None
                try:
                    us = _bound(socket.SOCK_DGRAM, h, port)
                    ts = _bound(socket.SOCK_STREAM, h, port)
                    udp, _ = await loop.create_datagram_endpoint(lambda: UDPServer(self), sock=us)
                    us = None
                    server = await asyncio.start_server(self.handle_tcp, sock=ts)
                except OSError as e:
                    # UDP уже открыт, а TCP — нет (Ч1а.03): закрыть и его, иначе порт держит сама программа и повтор не
                    # проходит никогда
                    for x in (us, ts, udp):
                        if x is not None:
                            x.close()
                    if errs.get(h) != str(e):
                        errs[h] = str(e)
                        print(f"dnsproxy: listen {h}:{port}: {e}", flush=True)
                    continue
                ls[h] = (udp, server, port)
                errs.pop(h, None)
                print(f"dnsproxy: {h}:{port}", flush=True)
            if errs and not self.__dict__.get("_listen_retry"):
                def again():
                    self._listen_retry = None
                    loop.create_task(self.sync_listeners())
                self._listen_retry = loop.call_later(1.0, again)

    # ---- приём запросов
    async def handle_tcp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.fresh()
        addr = (writer.get_extra_info("peername") or ("",))[0]
        ip = self.client(addr) or addr
        tcp = self.__dict__.setdefault("tcp_conns", {})          # тесты собирают Proxy без __init__
        tcp[ip] = tcp.get(ip, 0) + 1
        try:
            if self.client(addr) is None or tcp[ip] > CLIENT_TCP_MAX:
                return          # один клиент не занимает все дескрипторы: иначе SERVFAIL у всех (П43)
            while True:
                head = await asyncio.wait_for(reader.readexactly(2), CLIENT_TCP_IDLE)
                query = await asyncio.wait_for(reader.readexactly(struct.unpack("!H", head)[0]), CLIENT_TCP_IDLE)
                q = parse_query(query)
                if not q:
                    return
                self.fresh()
                reply = await self.resolve(query, q, self.client(addr) or ip)
                writer.write(struct.pack("!H", len(reply)) + reply)
                await asyncio.wait_for(writer.drain(), CLIENT_TCP_IDLE)    # клиент не читает ответы — закрыть
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError):
            pass
        finally:
            tcp[ip] -= 1
            if not tcp[ip]:
                tcp.pop(ip, None)
            writer.close()

    def stats_loop(self) -> None:
        self._write_stats()
        for t in (self.__dict__.get("times") or {}).values():
            t.names *= 0.98                         # «путь большинства» — о последних минутах, а не о прошлой неделе
        asyncio.get_running_loop().call_later(STATS_EVERY, self.stats_loop)

    def _write_stats(self) -> None:
        p = self.cfg.get("stats")
        if p:
            try:
                with open(p + ".tmp", "w") as f:
                    json.dump({"pid": os.getpid(), "at": time.time(), "cache": len(self.cache),
                               "encrypt": self.cfg.get("encrypt") or "plain", "last_ok": self.last_ok,
                               "last_error": self.last_error, "last_error_at": self.last_error_at,
                               "direct_ok_at": self.direct_ok_at, "direct_fail_at": self.direct_fail_at,
                               # пути «Напрямую — адрес» (1.25.0): метка → [ответил, не ответил]
                               "addr_direct": {str(m): [p.ok_at, p.fail_at] for m, p in self.dpaths.items() if m},
                               # молчащие серверы в конце очереди (вариант В): строка на «Сервере»
                               "last": self._last_view(),
                               "times": self._times_view(),         # общие серверы: время ответа (#96)
                               "recent": self._recent(),            # [имён, без ответа или поздно] за BAD_MINUTES минут
                               "closed": dict(self.__dict__.get("listen_err") or {}),   # адреса, которые не открылись
                               **self.stats}, f)
                os.replace(p + ".tmp", p)
            except OSError:
                pass

    def beat_loop(self) -> None:
        """Пульс для панели, раз в секунду: цикл событий жив (mtime файла beat). Остановился — панель перезапустит (Ч1а.02):
        по счётчикам, раз в STATS_EVERY, зависание было видно только через две минуты."""
        p = self.cfg.get("beat")
        if p:
            try:
                with open(p, "a"):
                    os.utime(p)
            except OSError:
                pass
        self._watch()
        asyncio.get_running_loop().call_later(1.0, self.beat_loop)


class UDPServer(asyncio.DatagramProtocol):
    def __init__(self, proxy: Proxy):
        self.proxy = proxy
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.proxy.fresh()
        who = self.proxy.client(addr[0])
        if who is None:
            return
        q = parse_query(data)
        if q:
            asyncio.get_running_loop().create_task(self._answer(data, q, addr, who))

    async def _answer(self, data, q, addr, who=None):
        try:
            reply = await self.proxy.resolve(data, q, who or addr[0])
        except Exception:  # noqa: BLE001
            reply = error_reply(data, q, RC_SERVFAIL)
        if self.transport is None or self.transport.is_closing():
            return          # адрес закрыли (выключили протокол), пока имя спрашивалось: отвечать не с чего (Ч1а.03)
        if len(reply) > q["udp_max"]:
            reply = truncated(reply, q)
        self.transport.sendto(reply, addr)


def tls_contexts(cafile: str | None = None) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """TLS для DoT и для DoH: DoH — HTTP/2 или HTTP/1.1, что выберет сервер (ALPN; Quad9 и Яндекс по HTTP/1.1 не отвечают,
    А1)."""
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx_doh = ssl.create_default_context(cafile=cafile)
    ctx_doh.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx_doh.set_alpn_protocols(["h2", "http/1.1"])
    return ctx, ctx_doh


async def probe(servers: list[str], mode: str, port: int = PORT, cafile: str | None = None) -> dict[str, dict]:
    """Сохранение «Сервера» (Л2.05): {запись: {"mode": способ, "enc": ответил им, "plain": ответил без шифрования, "cert": сертификат не
    подошёл}} — тем же кодом, что у настоящих запросов, все сразу; цифры — способом mode, запись с именем — как вписана (#96), и
    без шифрования её не спрашивают. Адрес DNS страны или провайдера (Shecan) DoH/DoT не умеет: с ним «DNS на сервере» не
    получал ни одного ответа, а панель сохраняла без слова."""
    p = Proxy.__new__(Proxy)
    p.cfg, p.pools, p.up_port = ({"upstream_port": port} if port != PORT else {}), {}, port
    p.ctx, p.ctx_doh = tls_contexts(cafile)

    async def ok(coro) -> tuple[bool, bool]:
        try:
            return bool(await asyncio.wait_for(coro, ENC_TIMEOUT)), False
        except Exception as e:  # noqa: BLE001  — не ответил, не тот сертификат, оборвал: «нет»
            return False, isinstance(e, ssl.SSLCertVerificationError)

    async def one(s: str):
        named = "://" in s
        how = srv(s)[0] if named else mode
        enc, cert = await ok(p._enc(check_query(), s, 0, how)) if how in ("doh", "dot") else (True, False)
        return s, {"mode": how, "enc": enc, "cert": cert, "plain": not named and (await ok(p._udp(check_query(), s, 0)))[0]}
    try:
        return dict(await asyncio.gather(*(one(s) for s in servers)))
    finally:
        for pool in p.pools.values():
            pool.close()


IP_FREEBIND = getattr(socket, "IP_FREEBIND", 15)     # Linux; в модуле socket Python 3.13 его нет
SO_RCVBUFFORCE = 33


def _room(s: socket.socket, size: int) -> None:
    """Очередь приёма сокета — не меньше size (ядро показывает вдвое больше): SO_RCVBUFFORCE — мимо предела системы
    (net.core.rmem_max), нет прав — SO_RCVBUF, сколько система даст. Больше, чем size, у системы по умолчанию — не трогать."""
    if s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) >= 2 * size:
        return
    for opt in (SO_RCVBUFFORCE, socket.SO_RCVBUF):
        try:
            s.setsockopt(socket.SOL_SOCKET, opt, size)
            return
        except OSError:
            continue


def _bound(kind: int, host: str, port: int) -> socket.socket:
    """Сокет DNS на адресе host:port с IP_FREEBIND (адреса на интерфейсе может ещё не быть). TCP — с SO_REUSEADDR, как
    у start_server: перезапуск не ждёт TIME_WAIT прежних соединений."""
    s = socket.socket(socket.AF_INET, kind)
    try:
        if kind == socket.SOCK_STREAM:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        else:
            _room(s, UDP_RCVBUF)
        s.setsockopt(socket.SOL_IP, IP_FREEBIND, 1)
        s.bind((host, port))
    except OSError:
        s.close()
        raise
    return s


def raise_open_files_limit() -> None:
    """Мягкий предел открытых файлов, унаследованный от панели (бывает 1024), — до жёсткого, как у sniproxy.py."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft < hard:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
        except (OSError, ValueError):
            pass


async def main(conf_path: str) -> None:
    raise_open_files_limit()
    proxy = Proxy(conf_path)
    loop = asyncio.get_running_loop()

    def hup(*_):
        # не add_signal_handler: тот ждёт очереди цикла событий, а первый же вопрос после новых настроек должен перечитать их сам
        # (Proxy.fresh, Ю2.06). И стоит он до первого слушающего сокета: вопросы приходят, как только тот открыт
        proxy.stale = True
        loop.call_soon_threadsafe(lambda: loop.create_task(proxy.reload(read=False)))
    signal.signal(signal.SIGHUP, hup)
    if globals().get("_EARLY_HUP"):
        proxy.stale = True          # SIGHUP, пришедший до цикла событий, — возможно, уже после чтения настроек
    # IP_FREEBIND (этап 2.3, часть 1в): адрес сервера в туннеле слушается и до того, как служба сервера его поднимет
    # (панель даёт его из конфига), — первый запрос клиента после запуска службы уже находит DNS; адрес, пропавший на
    # перезапуск сервера, сокеты не теряют. Адресов несколько (режим хоста — у каждого включённого сервера свой; этап 2.4,
    # часть 2б): не открылся ни один — программа не запустилась (панель скажет), часть — остальные пробуются снова
    await proxy.sync_listeners()
    if not proxy.listeners:
        print(f"dnsproxy: nothing to listen on: {'; '.join(proxy.listen_err.values()) or 'no address'}", flush=True)
        sys.exit(1)
    stop = asyncio.Event()
    loop.add_signal_handler(signal.SIGTERM, stop.set)
    loop.add_signal_handler(signal.SIGINT, stop.set)
    await proxy.reload(read=False)      # SIGHUP до цикла событий: настройки уже новые, адреса — могли смениться
    proxy.beat_loop()
    proxy.stats_loop()
    await stop.wait()
    # соединения клиентов по TCP закрываются сразу (Python 3.13+): иначе простаивающее держится до CLIENT_TCP_IDLE (10 с),
    # а панель ждёт 5 с и убивает процесс
    servers = [x[1] for x in proxy.listeners.values()]
    for server in servers:
        server.close()
        close = getattr(server, "close_clients", None)
        if close:
            close()
    for server in servers:
        await server.wait_closed()


if __name__ == "__main__":
    if sys.argv[1:2] == ["--probe"]:              # панель при сохранении «Сервера»: {"servers": [...], "mode": "doh"}
        _d = json.loads(sys.stdin.read() or "{}")
        print(json.dumps(asyncio.run(probe([str(x) for x in (_d.get("servers") or [])][:8], str(_d.get("mode"))))))
        os._exit(0)
    asyncio.run(main(sys.argv[1]))
    # Потоки запросов HTTP/3 и проверки пути (dohttp.run_h3) не прерываются и держали бы выход до своего срока (до 5 с,
    # а замёрзший сервер — ровно 5 с), а панель на SIGTERM ждёт 5 с и потом убивает процесс — под блокировкой прохода.
    # Счётчики пишутся раз в STATS_EVERY — выходим сразу.
    os._exit(0)

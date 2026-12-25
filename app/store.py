"""Хранение настроек панели в /data/state.json."""
from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import threading
import time

from . import clbal, config, dnsaddr, groups, inaddr, protos, revexit, srcaddr
from .i18n import Msg, MsgError

log = logging.getLogger("awgr.store")

STATE_PATH = os.path.join(config.DATA_DIR, "state.json")
# однократные исправления состояния прежних выпусков: сделанные записаны в state["upgraded"]
RULE_NAMES = "rule_names"       # подписи правил именем выхода из окна выхода до 1.21.0 (drop_auto_comments)
# приглашения клиентов в бота (1.22.0): бот начинает читать сообщения и без управления. Где бот был только для
# уведомлений, его же могла читать другая программа (вторая панель) — там приглашения выключены, пока их не включат
CLIENT_BOT = "client_bot"
# «Включить бот» (1.23.0) — главный выключатель: раньше «Присылать уведомления» не трогал управление и клиентов
# в боте. Где бот работал без уведомлений (управление или клиенты), он включается — и уведомления пойдут
# (решение владельца 2026-11-19: «пусть присылает, сами снимут»)
BOT_SWITCH = "bot_switch"
# настройки по протоколам (1.27.0, этап 2.3, С10): у обновившихся WireGuard один раз получает копию настроек AmneziaWG
# (protos.COPIED: адреса, DNS, «видят контейнеры», ограничение скорости) — с первого дня его клиенты защищены так же; дальше
# каждый протокол настраивают отдельно. Новая установка — отметка сразу: у AmneziaWG там умолчания, копировать нечего
WG_SETTINGS = "wg_settings"
# «Фильтр по DNS» и «Запасной DNS для „Напрямую“» убраны (1.27.0, этап 2.3, часть 2; решение владельца 2026-12-05): у
# обновившихся их настройки уходят из состояния один раз, а с ними файлы набора адресов и окна перехвата фильтра в папке
# данных; таблицу набора в сети цели убирает проход (Engine._drop_old_dom). Возврат на прежний выпуск их не вернёт —
# включить там снова
DNS_GONE = "dns_gone"
DNS_GONE_SETTINGS = ("dom_filter", "fallback_dns", "fallback_dns_on")
# сказать один раз после запуска (Engine.tell): [[событие, параметры], …]. В состоянии, а не в памяти: исправление может сделать
# модуль установщика (перенос, уборка) раньше, чем запустится панель
TELL = "tell"
# восстановление из копии пишет сначала настройки, потом файлы серверов: отметка стоит от первой записи до последней. Панель,
# которая нашла её при запуске (Engine.restore_cut), говорит, что копия восстановлена не полностью (Ч2а4.02). Файл, а не строка в
# состоянии: убрать его можно и на полном диске
RESTORING = "restoring"
DNS_GONE_FILES = ("dns-set.json", "dns-set-wg.json", "dom-wide.json")
# один DNS на все протоколы (владелец 2026-12-10 12:29; этап 2.4, часть 2б): серверы DNS, «DNS на сервере» и шифрование —
# только в settings (protos.DNS_FIELDS). В блоках остальных протоколов они были только в ветке 1.27.0 (этап 2.3, часть 2б) —
# уходят один раз; у выпусков их там не было, и отметка ничего не меняет
DNS_SHARED = "dns_shared"
UPGRADES = (RULE_NAMES, CLIENT_BOT, BOT_SWITCH, WG_SETTINGS, DNS_GONE, DNS_SHARED)

DEFAULT_STATE = {
    "version": 1,
    "routing": {
        "default": "direct",
        # новая установка — без правил и списков (решение владельца 2026-11-19); правила страны — в окне правила, как
        # любые (кнопок «Применить для …» с 1.27.0 нет). До 1.22.0 здесь были Россия, Китай и Иран напрямую — у
        # обновившихся они остаются
        "rules": [],
    },
    "upstreams": [],
    "lists": [],
    "clients": {},
    "keys": {},
    "limits": {},     # срок и лимит трафика клиентов (limits.py)
    "shares": {},     # личные ссылки клиентов: токен → {pk, created}
    "cps": {},        # свои I1–I5 клиента: pk → {preset: имя шаблона | "custom", values}
    "chost": {},      # свой адрес сервера в конфиге клиента: pk → адрес из host_choices (с 1.21.0, #37)
    # сервер сам звонит клиенту (сторона B обратного выхода, этап 3.1, часть 6б): pk → «ip|имя:порт»; "" — снято, строки Endpoint и
    # PersistentKeepalive панели ещё в конфиге его сервера (их убирает проход — ServerManager.sync_dials)
    "dial": {},
    # клиенты из нескольких устройств (#88; этап 3.2, часть 3а) — groups и devices — здесь не стоят: их нет, пока нет такого клиента
    # (groups.py), и state.json остальных не меняется. Так же lhost — «Адрес в ссылке» пользователя SOCKS5 (ключ → адрес сервера в его
    # локальной сети; этап 3.2, часть 5): есть, пока у кого-то выбран не 127.0.0.1
    # «Клиенты видят друг друга» (проверка Ф, Ф1-04): у новой установки — нет; у обновившихся поля нет — да, как раньше
    "settings": {"list_update_hours": 24, "client_to_client": False},
}

# Новая установка (1.27.0, этап 2.5, часть 3б; владелец 2026-12-13 05:10): AmneziaWG, WireGuard и SOCKS5 выключены, портов
# нет, пока их не включат на «Сервере». Что выключить, знает установщик — новый ли сервер AmneziaWG он делает и остались ли
# ключи WireGuard от прошлой установки: файл data/new-install.json ({"off": ["awg", "wg", "socks"]}) он пишет только там, где
# нет state.json. Первое состояние (Store без state.json) пишет эти выключатели явно и убирает файл. protos.DEFAULT_ON не
# меняется: это «записи нет» — у обновившихся с 1.26.0 протоколы выключились бы. Сервер, оставленный прошлой установкой, с
# ключами и клиентами установщик не называет — его клиенты работают. Запись выключателя AmneziaWG (system.AWG_OFF) у первого
# состояния — тоже «выключен»: её пишет установщик вместе с выключенным контейнером, а повтор оборванной установки этот
# контейнер уже находит и «awg» в файл не пишет (иначе панель включила бы его по записи)
NEW_INSTALL = "new-install.json"
AWG_OFF_NAME = "awg-off.json"

ID_RE = re.compile(r"^[a-z0-9_]{1,24}\Z")

# Списки, чей текст вводят руками (сети и домены, до LIST_TEXT_MAX): текст лежит в своём файле texts/<id>-<метка>.txt
# рядом с state.json, а в состоянии — только метка файла "text" и пустой "source". Так state.json маленький: он
# пишется целиком при каждом изменении и копируется на каждый запрос. Резервная копия несёт сами тексты
# (snapshot(texts=True)). Прежний выпуск, запущенный на этих файлах, увидит такие списки пустыми — текст вернёт
# загрузка резервной копии.
TEXT_KINDS = ("manual", "domains")
TEXT_RE = re.compile(r"^[0-9a-f]{16}\Z")


def new_id(prefix: str) -> str:
    return f"{prefix}{secrets.token_hex(3)}"


def to_disk(st: dict) -> dict:
    """Состояние в памяти → для state.json и копии, как его поймёт прежний выпуск. Клиенты из устройств — первыми: остальные
    переводят и копии их правил у каждого устройства."""
    return dnsaddr.to_disk(srcaddr.to_disk(protos.to_disk(revexit.to_disk(clbal.to_disk(groups.to_disk(st))))))


def from_disk(st: dict) -> dict:
    """Обратно (в том же состоянии), в обратном порядке: отпечаток клиента из устройств сверяется с правилами, какие они в памяти."""
    return groups.from_disk(clbal.from_disk(revexit.from_disk(protos.from_disk(dnsaddr.from_disk(srcaddr.from_disk(st))))))


def fsync_dir(path: str) -> None:
    """Сбросить на диск саму папку: после os.replace новое имя файла иначе может не пережить сбой питания."""
    try:
        d = os.open(path or ".", os.O_RDONLY)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    except OSError:
        pass

class Store:
    def __init__(self, path: str = STATE_PATH):
        self.path = path
        self.text_dir = os.path.join(os.path.dirname(path), "texts")
        self.lock = threading.RLock()
        self.rev = 0
        self._texts: set[str] = set()       # файлы текстов, на которые ссылается записанное состояние
        self._damaged = False               # state.json был повреждён, взята прежняя копия (_read)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path):
            self.state = self._read()
            for k, v in DEFAULT_STATE.items():
                self.state.setdefault(k, copy.deepcopy(v))
            self._texts = self._text_refs(self.state)
            # раньше всего, что пишет в блоки протоколов: испорченный блок они заменили бы пустым — «записи нет» (Щ2.07)
            broken = protos.fix_broken(self.state)
            # копия настроек AmneziaWG в WireGuard (С10) — раньше всего, что пишет адреса протоколов: WireGuard берёт
            # адреса AmneziaWG как были, а не адрес панели
            copied = Store.wg_settings_once(self.state)
            moved = self._installer_host()
            if self._upgrade() or moved or copied or broken or not os.path.exists(path):  # нет файла — взяли копию (_read)
                self._write()
            elif self._damaged:
                try:
                    self._write()           # «сказать один раз» — на диск: первым состояние мог открыть модуль установщика
                except OSError as e:        # диск полон (от этого файл и мог испортиться): панель всё равно запускается
                    log.warning("state.json: %s", e)
            self._drop_new_install()        # состояние уже есть: файл новой установки — прежний, не для него
        else:
            self.state = copy.deepcopy(DEFAULT_STATE)
            self.state["upgraded"] = list(UPGRADES)
            Store.split_hosts(self.state)   # входящий адрес клиентов — явно с первого запуска (PUBLIC_HOST из .env)
            off = Store.new_install_off(self.state, os.path.dirname(path))
            self._write()
            self._drop_new_install()        # после записи: оборвётся между ними — следующий запуск прочтёт его снова
            if off:
                log.info("a new install: %s off until switched on", ", ".join(protos.TITLE[p] for p in off))

    def _drop_new_install(self) -> None:
        try:
            os.remove(os.path.join(os.path.dirname(self.path), NEW_INSTALL))
        except OSError:
            pass

    @staticmethod
    def new_install_off(state: dict, data_dir: str) -> list[str]:
        """Первое состояние новой установки (NEW_INSTALL): выключатели протоколов, которые назвал установщик, — явно
        «выключен»; AmneziaWG — и тогда, когда есть запись его выключателя (контейнер или служба на хосте). Нет файла,
        испорчен — только по записи (иначе — как раньше: включены, кроме SOCKS5). → выключенные, в порядке PROTOS."""
        names: list = []
        try:
            with open(os.path.join(data_dir, NEW_INSTALL), encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict) and isinstance(d.get("off"), list):
                names = d["off"]
        except (OSError, ValueError, RecursionError):
            pass
        try:
            with open(os.path.join(data_dir, AWG_OFF_NAME), encoding="utf-8") as f:
                rec = json.load(f)
            if isinstance(rec, dict) and rec.get("mode") in ("container", "host"):
                names = [*names, "awg"]
        except (OSError, ValueError, RecursionError):
            pass
        off = [p for p in protos.PROTOS if p in names]
        for p in off:
            protos.edit(state, p)[protos.switch_key(p)] = False
        return off

    def _upgrade(self) -> bool:
        """Прежние имена шаблонов маскировки у клиентов (cps.RENAMED), шифрование DNS на сервере у тех, кто
        включил его до 1.16.0. True — что-то поменялось."""
        from .cps import RENAMED
        dns_enc = Store.missing_dns_enc(self.state)     # до отметок ниже: по ним видно, какой выпуск писал файл
        changed = False
        for e in (self.state.get("cps") or {}).values():
            if isinstance(e, dict) and e.get("preset") in RENAMED:
                e["preset"] = RENAMED[e["preset"]]
                changed = True
        if Store.drop_auto_comments_once(self.state):
            changed = True
        if Store.client_bot_once(self.state):
            changed = True
        if Store.bot_switch_once(self.state):
            changed = True
        if Store.wg_settings_once(self.state):
            changed = True
        if Store.dns_gone_once(self.state):
            changed = True
            for name in DNS_GONE_FILES:      # адреса набора фильтра и его окно перехвата — больше незачем
                try:
                    os.remove(os.path.join(os.path.dirname(self.path), name))
                except OSError:
                    pass
        if Store.dns_shared_once(self.state):
            changed = True
        if any(isinstance(l, dict) and l.get("kind") in TEXT_KINDS and l.get("source")
               for l in self.state.get("lists") or []):
            changed = True              # state.json до 1.21.0: тексты списков — в свои файлы (_write)
        s = self.state.get("settings") or {}
        if s.get("panel_dns") and "panel_dns_enc" not in s:
            s["panel_dns_enc"] = dns_enc
            changed = True
        if Store.split_hosts(self.state):
            changed = True
        if protos.fix_routes(self.state):
            changed = True              # выход из «По умолчанию» протокола удалили в прежнем выпуске
        if inaddr.tidy(self.state):
            changed = True              # входящий адрес убрали в прежнем выпуске, а его порт и «звонит на» остались (этап 4)
        if srcaddr.normalize(self.state):
            changed = True              # адрес, которого нет в списке сервера (файл правили руками): основной
        return changed

    def _installer_host(self) -> bool:
        """install.sh сменил адрес сервера (новый IP, ответ «какой адрес в конфигах»): файл client-host — прежний и
        новый адрес. Конфиги, которые были на прежнем (входящий адрес сервера — он), переходят на новый, как до 1.25.0,
        когда адрес клиентов брался из PUBLIC_HOST. Другой, выбранный в панели, остаётся. Файл — один раз."""
        p = os.path.join(os.path.dirname(self.path), "client-host")
        try:
            with open(p, encoding="utf-8") as f:
                old, new = (f.read().split("\n") + ["", ""])[:2]
            os.remove(p)
        except OSError:
            return False
        old, new = old.strip(), new.strip()
        if not new or not re.fullmatch(r"[A-Za-z0-9.\-:]{1,253}", new):
            return False
        changed = Store.split_hosts(self.state)    # 1.24.0: адрес клиентов был PUBLIC_HOST — прежний
        for p in protos.CONFIGS:                   # у каждого протокола свой входящий адрес (С10); у SOCKS5 — пустой
            if protos.section(self.state, p).get("client_host") not in (old, None, ""):
                continue
            s = protos.edit(self.state, p)
            s["client_host"] = new
            extra = s.get("extra_hosts") if isinstance(s.get("extra_hosts"), list) else []
            if not srcaddr.ipv4(new) and ":" not in new and new not in extra and len(extra) < 16:
                s["extra_hosts"] = [new, *extra]
            changed = True
        return changed

    @staticmethod
    def split_hosts(state: dict) -> bool:
        """Входящий адрес сервера (адрес в конфигах клиентов, 1.25.0) отдельно от адреса панели: до 1.25.0 без своего
        «Адреса в конфигах» клиенты брали внешний адрес сервера (public_host или PUBLIC_HOST из .env), и он же — адрес
        панели. Теперь адрес клиентов записан явно, и смена адреса панели его не трогает. Каждый запуск, а не один раз:
        панель до 1.25.0 могла снова оставить поле пустым («Внешний адрес сервера»), и после возврата клиенты не должны
        уйти на адрес панели. Домен в выборе остаётся: он — в «Дополнительных входящих адресах». С 1.27.0 — у каждого
        протокола (свой входящий адрес и свои дополнительные, С10): иначе клиенты WireGuard уходили бы за адресом
        панели. True — поменялось."""
        s = state.setdefault("settings", {})
        changed = False
        for p in protos.CONFIGS:                # у SOCKS5 пустой — адрес AmneziaWG (users.client_host)
            sec = protos.section(state, p)
            if sec.get("client_host"):
                continue
            # у остальных протоколов — адрес клиентов AmneziaWG (тот же сервер; так и копия С10), иначе адрес панели
            h = (s.get("client_host") if p != "awg" else None) or s.get("public_host") or config.PUBLIC_HOST
            if not h:
                continue
            sec = protos.edit(state, p)
            sec["client_host"] = h
            extra = sec.get("extra_hosts") if isinstance(sec.get("extra_hosts"), list) else []
            if not srcaddr.ipv4(h) and ":" not in h and h not in extra and len(extra) < 16:
                sec["extra_hosts"] = [h, *extra]
            changed = True
        return changed

    @staticmethod
    def missing_dns_enc(src: dict) -> str:
        """Шифрование для DNS на сервере, включённого без записанного шифрования, в состоянии или копии src.
        Без отметки RULE_NAMES (файл до 1.21.0) — «plain»: DNS на сервере включили в 1.15.0, до шифрования, и DoH
        по умолчанию сломал бы DNS клиентов, если серверы в настройках его не умеют. С ней — «doh», с которым DNS на
        сервере и работал: так его включала кнопка «Применить для …» 1.22.0, не записывая шифрования, и первый же
        перезапуск панели ставил «Без шифрования»."""
        done = src.get("upgraded")
        return "doh" if isinstance(done, list) and RULE_NAMES in done else "plain"

    @staticmethod
    def _mark(state: dict, mark: str) -> bool:
        """Отметка однократного исправления mark — в state["upgraded"]: только известные, в порядке UPGRADES. True — список
        поменялся. Без постоянного порядка две такие отметки переставляли друг друга (каждая — в конец), и состояние
        записывалось заново при каждом запуске панели."""
        cur = state.get("upgraded")
        have = {mark, *(x for x in cur if isinstance(x, str))} if isinstance(cur, list) else {mark}
        want = [x for x in UPGRADES if x in have]
        if cur != want:
            state["upgraded"] = want
            return True
        return False

    @staticmethod
    def client_bot_once(state: dict, source: dict | None = None) -> bool:
        """Один раз для состояния (или копии) до 1.22.0: бот с токеном, но без управления, продолжает только
        присылать уведомления — приглашения клиентов выключены. Дальше галочка — решение человека.
        source — откуда взято состояние (копия), если не оно само. True — что-то поменялось."""
        done = (source if source is not None else state).get("upgraded")
        done = [x for x in done if x in UPGRADES] if isinstance(done, list) else []
        if CLIENT_BOT in done:
            if state.get("upgraded") != done:
                state["upgraded"] = done
                return True
            return False
        src = ((source if source is not None else state).get("settings") or {}).get("telegram")
        tg = (state.get("settings") or {}).get("telegram")
        if isinstance(src, dict) and isinstance(tg, dict) and src.get("token") and not src.get("control") \
                and "clients" not in src:
            tg["clients"] = False
        state["upgraded"] = [x for x in (state.get("upgraded") if isinstance(state.get("upgraded"), list) else [])
                             if x in UPGRADES and x != CLIENT_BOT] + [CLIENT_BOT]
        return True

    @staticmethod
    def bot_switch_once(state: dict, source: dict | None = None) -> bool:
        """Один раз для состояния (или копии) до 1.23.0: бот с токеном, у которого работало управление или клиенты
        по приглашению, а «Присылать уведомления» было выключено, — включается («Включить бот» теперь выключает
        всё). Идёт после client_bot_once: у того бота до 1.22.0 клиенты уже выключены. True — что-то поменялось."""
        done = (source if source is not None else state).get("upgraded")
        if isinstance(done, list) and BOT_SWITCH in done:
            return Store._mark(state, BOT_SWITCH)
        tg = (state.get("settings") or {}).get("telegram")
        if isinstance(tg, dict) and tg.get("token") and not tg.get("enabled") and (tg.get("control") or tg.get("clients")):
            tg["enabled"] = True
        Store._mark(state, BOT_SWITCH)
        return True

    @staticmethod
    def wg_settings_once(state: dict, source: dict | None = None) -> bool:
        """Один раз для состояния (или копии) до 1.27.0 (С10, С16): WireGuard получает копию настроек AmneziaWG
        (protos.copy_from_awg — только то, чего у него ещё нет). source — откуда взято состояние (копия). Блок протокола в
        источнике уже есть — копия была, и отметки нет только потому, что её стёрла 1.26.0 (возврат на неё и снова вперёд):
        ограничение скорости и адреса, которые у WireGuard убрали, возвращались сами (Ч2б.02). Смотреть — в источнике: блок
        восстанавливаемого состояния создаёт и restore_state. True — что-то поменялось."""
        src = source if source is not None else state
        done = src.get("upgraded")
        if isinstance(done, list) and WG_SETTINGS in done:
            return Store._mark(state, WG_SETTINGS)
        had = src.get("settings") if isinstance(src.get("settings"), dict) else {}
        for p in [p for p in protos.PROTOS if not isinstance(had.get(p), dict)]:
            protos.copy_from_awg(state, p)
        Store._mark(state, WG_SETTINGS)
        return True

    @staticmethod
    def dns_gone_once(state: dict, source: dict | None = None) -> bool:
        """Один раз для состояния (или копии) до 1.27.0: настройки «фильтра по DNS» и запасного DNS для «Напрямую»
        (DNS_GONE_SETTINGS) — прочь из общих настроек и из настроек протоколов. source — откуда взято состояние (копия).
        Запасной DNS был включён и действовал («DNS на сервере» включён) — сказать об этом один раз (TELL, Ч6.06): в странах,
        где шифрованный DNS режут, без него у клиентов «Напрямую» сайты могут не открываться сразу после обновления.
        True — что-то поменялось (впервые или поправлены отметки; файлы фильтра в папке данных тогда убирает
        Store._upgrade — повторно безвредно)."""
        src = source if source is not None else state
        done = src.get("upgraded")
        if isinstance(done, list) and DNS_GONE in done:
            return Store._mark(state, DNS_GONE)
        was = src.get("settings") if isinstance(src.get("settings"), dict) else {}
        fb = was.get("fallback_dns")
        fb = [str(x)[:100] for x in fb if isinstance(x, str) and x.strip()] if isinstance(fb, list) else []
        if was.get("panel_dns") and was.get("fallback_dns_on") and fb:
            state[TELL] = [["ev.dns_fallback_gone", {"addr": ", ".join(fb[:4])}]]
        s = state.get("settings") if isinstance(state.get("settings"), dict) else {}
        for sec in [s, *(s.get(p) for p in protos.PROTOS if p != "awg")]:
            if isinstance(sec, dict):
                for k in DNS_GONE_SETTINGS:
                    sec.pop(k, None)
        Store._mark(state, DNS_GONE)
        return True

    @staticmethod
    def dns_shared_once(state: dict, source: dict | None = None) -> bool:
        """Один раз для состояния (или копии): серверы DNS, «DNS на сервере» и шифрование (protos.DNS_FIELDS) — прочь из
        блоков остальных протоколов: DNS один на все (владелец 2026-12-10 12:29), его настройки — только в settings. Там
        они были только в ветке 1.27.0 (этап 2.3, часть 2б). source — откуда взято состояние (копия). True — что-то
        поменялось."""
        done = (source if source is not None else state).get("upgraded")
        if isinstance(done, list) and DNS_SHARED in done:
            return Store._mark(state, DNS_SHARED)
        s = state.get("settings") if isinstance(state.get("settings"), dict) else {}
        for p in protos.PROTOS:
            sec = s.get(p) if p != "awg" else None
            if isinstance(sec, dict):
                for k in protos.DNS_FIELDS:
                    sec.pop(k, None)
        Store._mark(state, DNS_SHARED)
        return True

    @staticmethod
    def drop_auto_comments_once(state: dict, source: dict | None = None) -> bool:
        """drop_auto_comments один раз: при первом запуске 1.21.0 и для копии прежнего выпуска.
        Потом имя правила, совпадающее с именем выхода, — уже своё название, и его не трогаем.
        source — откуда взято состояние (копия), если не оно само. True — что-то поменялось."""
        done = (source if source is not None else state).get("upgraded")
        done = [x for x in done if x in UPGRADES] if isinstance(done, list) else []    # из копии — только известные
        if RULE_NAMES in done:
            if state.get("upgraded") != done:
                state["upgraded"] = done
                return True
            return False
        Store.drop_auto_comments(state)
        state["upgraded"] = done + [RULE_NAMES]
        return True

    @staticmethod
    def drop_auto_comments(state: dict) -> bool:
        """До 1.21.0 окно выхода подписывало созданное им правило именем выхода, и строка правила
        выглядела как «mobile — ● mobile». Такая подпись ничего не добавляет к выходу справа —
        убираем её (у общих правил и правил клиентов). Своё название, отличное от имени выхода,
        остаётся. True — что-то поменялось."""
        names = {"up:" + u["id"]: u.get("name") for u in state.get("upstreams") or [] if isinstance(u, dict)
                 and isinstance(u.get("id"), str)}
        changed = False
        groups = [(state.get("routing") or {}).get("rules")]
        groups += [c.get("rules") for c in (state.get("clients") or {}).values() if isinstance(c, dict)]
        for rules in groups:
            for r in rules if isinstance(rules, list) else []:
                if isinstance(r, dict) and r.get("comment") and r.get("comment") == names.get(r.get("outbound")):
                    r["comment"] = ""
                    changed = True
        return changed

    def _read(self) -> dict:
        """state.json, а если он повреждён (оборван при сбое питания, диск переполнился) — прежняя версия
        из state.json.bak: раньше панель с таким файлом не запускалась вовсе. Повреждённый файл остаётся
        рядом как state.json.broken. Нет и запасной копии — ошибка, как прежде: запуск с пустыми
        настройками молча пустил бы всех клиентов напрямую."""
        def load(p: str) -> dict:
            with open(p) as f:
                d = json.load(f)
            if not isinstance(d, dict):
                raise ValueError("state is not an object")
            # «Напрямую — адрес» (1.25.0): в памяти одной строкой "direct@…"; свой DNS правила — весь список в "dns"
            return from_disk(d)
        try:
            return load(self.path)
        except (OSError, ValueError) as e:
            try:
                state = load(self.path + ".bak")
            except (OSError, ValueError):
                raise e from None
            log.warning("state.json is damaged (%s): using the previous version from state.json.bak; "
                        "the damaged file is kept as state.json.broken", e)
            # прежняя версия встаёт на место state.json сразу, а не при первой записи: раньше повреждённый файл
            # переименовывался, и если первая запись не удалась (нет места), следующий запуск видел «нет файла» и
            # начинал с пустых настроек — клиенты мимо выходов (Г6 глубокой проверки 1.23.0). Не вышло скопировать —
            # state.json остаётся повреждённым, и следующий запуск снова возьмёт state.json.bak
            try:
                shutil.copyfile(self.path, self.path + ".broken")
                os.chmod(self.path + ".broken", 0o600)      # закрытые ключи клиентов, токен бота: как state.json
                tmp = self.path + ".restore"
                shutil.copyfile(self.path + ".bak", tmp)
                os.chmod(tmp, 0o600)
                with open(tmp, "rb") as f:
                    os.fsync(f.fileno())
                os.replace(tmp, self.path)
                fsync_dir(os.path.dirname(self.path))
            except OSError as err:
                log.warning("could not put state.json.bak in place: %s", err)
            # человеку — один раз (Ч2а3.01): последнее изменение пропало. Выключенный сервер мог снова включиться, а включённый —
            # выключиться, и в журнале об этом стояло только «сервер включён»
            self._damaged = True
            told = [x for x in state.get(TELL) or [] if isinstance(x, list) and x and x[0] != "ev.state_damaged"]
            state[TELL] = [*told, ["ev.state_damaged", {}]]
            return state

    def restoring(self, on: bool) -> None:
        """Отметка «идёт восстановление из копии» (RESTORING): поставить — на диск до возврата; не записалась — ошибка (ничего
        ещё не тронуто)."""
        p = os.path.join(os.path.dirname(self.path), RESTORING)
        if on:
            try:
                with open(p, "w") as f:
                    f.write(f"{int(time.time())}\n")
                    f.flush()
                    os.fsync(f.fileno())
                fsync_dir(os.path.dirname(p))
            except OSError:
                # место кончилось на ней самой: пустой файл сказал бы при следующем запуске «восстановлено не полностью» (Ш3.03)
                with contextlib.suppress(OSError):
                    os.unlink(p)
                raise
            return
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass

    def restore_left(self) -> bool:
        """Прошлое восстановление из копии оборвалось посреди (отметка на месте)."""
        return os.path.exists(os.path.join(os.path.dirname(self.path), RESTORING))

    def _write(self, state: dict | None = None) -> None:
        state = self.state if state is None else state
        refs = self._save_texts(state)          # сначала тексты: state.json ссылается только на записанное
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            # «Напрямую — адрес» — как поймёт панель до 1.25.0: "direct" и адрес рядом (srcaddr.to_disk); в своём DNS
            # правила — только обычные адреса, DoH и DoT — рядом (dnsaddr.to_disk); «только для WireGuard» — выключенным
            # правилом и отметкой рядом (protos.to_disk)
            # обратный выход (этап 3.1, часть 6а): его резерв — «Блокировать» для прежнего выпуска, настоящий — рядом (revexit.to_disk);
            # клиент из устройств (этап 3.2, часть 3а): каждое устройство — клиентом с копией правил и выхода (groups.to_disk);
            # своя балансировка клиента (#93): выход, которым его поведёт прежний выпуск (clbal.to_disk)
            json.dump(to_disk(state), f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        # прежняя версия — жёсткой ссылкой рядом (тот же файл, без копирования): её читает _read
        bak = self.path + ".bak"
        try:
            if os.path.exists(self.path):
                if os.path.lexists(bak):
                    os.remove(bak)
                os.link(self.path, bak)
        except OSError:
            pass                        # файловая система без жёстких ссылок — живём без запасной копии
        os.replace(tmp, self.path)
        # лишние тексты — после записи; тексты прежнего состояния остаются: оно теперь state.json.bak
        self._drop_texts(refs | self._texts)
        self._texts = refs

    # --- тексты ручных списков (TEXT_KINDS) --------------------------------
    @staticmethod
    def _text_refs(state: dict) -> set[str]:
        return {f"{l['id']}-{l['text']}.txt" for l in state.get("lists") or []
                if isinstance(l, dict) and isinstance(l.get("id"), str) and ID_RE.match(l["id"])
                and isinstance(l.get("text"), str) and TEXT_RE.match(l["text"])}

    def _save_texts(self, state: dict) -> set[str]:
        """Текст, который пришёл в "source" (ввод в панели, резервная копия, state.json до 1.21.0), — в файл
        texts/<id>-<метка>.txt (метка — от содержимого: новый текст — новый файл, старый цел до записи
        state.json); в состоянии остаются пустой "source" и метка "text". → файлы, на которые оно ссылается."""
        wrote = False
        for l in state.get("lists") or []:
            if not (isinstance(l, dict) and l.get("kind") in TEXT_KINDS and isinstance(l.get("id"), str)
                    and ID_RE.match(l["id"]) and l.get("source")):
                continue
            text = str(l["source"])
            h = hashlib.sha256(text.encode()).hexdigest()[:16]
            path = os.path.join(self.text_dir, f"{l['id']}-{h}.txt")
            if not os.path.exists(path):
                os.makedirs(self.text_dir, mode=0o700, exist_ok=True)
                tmp = path + ".tmp"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(text)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, path)
                wrote = True
            l["source"], l["text"] = "", h
        if wrote:
            fsync_dir(self.text_dir)        # имя нового файла — на диске раньше, чем state.json со ссылкой на него
        return self._text_refs(state)

    def _drop_texts(self, keep: set[str]) -> None:
        try:
            names = os.listdir(self.text_dir)
        except OSError:
            return
        for n in names:
            if n not in keep:
                try:
                    os.remove(os.path.join(self.text_dir, n))
                except OSError:
                    pass

    def list_text(self, lid: str) -> str:
        """Текст ручного списка (сети или домены) — из его файла. Нет файла — "" (и запись в журнал)."""
        with self.lock:
            l = Store.lst(self.state, lid)
            return self._read_text(l) if l else ""

    def _read_text(self, l: dict) -> str:
        if l.get("source") or l.get("kind") not in TEXT_KINDS:
            return l.get("source") or ""
        h = l.get("text")
        if not (isinstance(h, str) and TEXT_RE.match(h) and ID_RE.match(l["id"])):
            return ""
        try:
            with open(os.path.join(self.text_dir, f"{l['id']}-{h}.txt"), encoding="utf-8") as f:
                return f.read()
        except OSError as e:
            log.warning("list %s: its text is lost (%s)", l["id"], e)
            return ""

    def snapshot(self, texts: bool = False) -> dict:
        """Копия состояния. texts — с текстами ручных списков в "source" (резервная копия): так состояние
        выглядело до 1.21.0, и его понимают прежние выпуски."""
        with self.lock:
            st = copy.deepcopy(self.state)
            if texts:
                for l in st.get("lists") or []:
                    if isinstance(l, dict) and l.get("kind") in TEXT_KINDS:
                        l["source"] = self._read_text(l)
                        l.pop("text", None)
                # «Напрямую — адрес» и свой DNS правила в копии — как на диске (прежние выпуски поймут)
                st = to_disk(st)
            return st

    def peek(self, fn):
        """fn(state) под блокировкой, без копии: для маленьких ответов (есть ли токен ссылки). fn ничего не
        меняет и возвращает только неизменяемое — строку, число, bool, копию нужного куска."""
        with self.lock:
            return fn(self.state)

    def mutate(self, fn):
        """fn(state) изменяет состояние; при исключении изменения откатываются. Новое состояние
        начинает действовать только после записи на диск: если записать не удалось (нет места, ошибка
        диска), панель не применяет то, что после перезапуска пропало бы."""
        with self.lock:
            draft = copy.deepcopy(self.state)
            result = fn(draft)
            self._write(draft)
            self.state = draft
            self.rev += 1
            return result

    # --- вспомогательные ---------------------------------------------------
    @staticmethod
    def upstream(state: dict, uid: str) -> dict | None:
        return next((u for u in state["upstreams"] if u["id"] == uid), None)

    @staticmethod
    def lst(state: dict, lid: str) -> dict | None:
        return next((l for l in state["lists"] if l["id"] == lid), None)

    @staticmethod
    def free_num(state: dict) -> int:
        used = {u["num"] for u in state["upstreams"]}
        for n in range(1, config.MAX_UPSTREAMS + 1):
            if n not in used:
                return n
        raise MsgError(Msg("err.too_many_upstreams", max=config.MAX_UPSTREAMS))

    @staticmethod
    def _rule_ref(rule: dict, idx: int, client: str | None = None) -> Msg:
        label = rule.get("comment") or f"#{idx + 1}"
        if client is not None:
            return Msg("ref.client_rule", rule=label, client=client)
        return Msg("ref.rule", rule=label)

    @staticmethod
    def outbound_refs(state: dict, target: str) -> list[Msg]:
        """Где используется выход (например 'up:u1a2b3c')."""
        refs = []
        r = state["routing"]
        for p, rec in protos.routes(state):
            if rec["default"] == target:
                refs.append(srcaddr.of_default(state, p, Msg("ref.default")))
        # балансировка в правиле и куда трафик правила, когда его месячный лимит исчерпан (1.24.0)
        uses = lambda rule: rule.get("outbound") == target or rule.get("balance_fb") == target or (  # noqa: E731
            rule.get("quota_action") == target) or (target.startswith("up:") and target[3:] in (rule.get("balance") or ()))
        for i, rule in enumerate(r["rules"]):
            if uses(rule):
                refs.append(Store._rule_ref(rule, i))
        for u in state["upstreams"]:
            if u.get("fallback") == target:
                refs.append(Msg("ref.fallback", name=u["name"]))
            if u.get("quota_action") == target:
                refs.append(Msg("ref.quota", name=u["name"]))
        if (state.get("settings", {}).get("telegram") or {}).get("via") == target:
            refs.append(Msg("ref.telegram"))
        for pk, c in state["clients"].items():
            name = c.get("name") or pk[:8]
            if uses(c):
                refs.append(Msg("ref.client", client=name))
            if c.get("rules_mode") == "custom":
                for i, rule in enumerate(c.get("rules") or []):
                    if uses(rule):
                        refs.append(Store._rule_ref(rule, i, name))
        return refs

    @staticmethod
    def replace_outbound(state: dict, target: str, new: str, spare: str | None = None) -> None:
        """Все ссылки на выход target (как в outbound_refs) → new. Там, где new не подходит
        (резерв самого выхода new; Telegram и «блок»), берётся spare, затем «напрямую»;
        лимит выхода, который указал бы на сам выход, становится «только сообщить».
        Правила клиентов меняются и в режиме «как у всех»: иначе при переключении на свои
        правила в них всплыл бы удалённый выход."""
        def pick(own: str | None = None, allow_block: bool = True, last: str = "direct") -> str:
            for c in (new, spare, last):
                if c and c != target and c != own and (allow_block or c != "block"):
                    return c
            return last

        def fix_rule(rule: dict) -> None:
            bal = rule.get("balance")
            if bal and target.startswith("up:") and target[3:] in bal:
                # балансировка в правиле (1.24.0): выход уходит из группы, замена-выход встаёт на его место
                rep = new[3:] if new.startswith("up:") and new != target else None
                ids = list(dict.fromkeys(rep if x == target[3:] else x for x in bal if rep or x != target[3:]))
                if ids:
                    rule["balance"], rule["outbound"] = ids, "up:" + ids[0]
                else:                   # в группе никого: обычное правило на замену
                    rule.pop("balance", None)
                    rule.pop("balance_fb", None)
                    rule["outbound"] = pick()
            elif rule["outbound"] == target:
                rule["outbound"] = pick()
            if rule.get("balance_fb") == target:
                rule["balance_fb"] = pick()
            if rule.get("quota_action") == target:     # лимит правила исчерпан → сюда (1.24.0)
                rule["quota_action"] = pick(last="notify")

        r = state["routing"]
        for _, rec in protos.routes(state):     # и «По умолчанию» остальных протоколов
            if rec["default"] == target:
                rec["default"] = pick()
        for rule in r["rules"]:
            fix_rule(rule)
        for u in state["upstreams"]:
            own = "up:" + u["id"]
            if u.get("fallback") == target:
                u["fallback"] = pick(own)
            if u.get("quota_action") == target:
                u["quota_action"] = "notify" if new == own else pick(own, last="notify")
        for c in state["clients"].values():
            if clbal.ids(c):            # своя балансировка клиента (#93) — те же поля, что у правила
                fix_rule(c)
            elif c.get("outbound") == target:
                c["outbound"] = pick()
            for rule in c.get("rules") or []:
                fix_rule(rule)
        tg = state.get("settings", {}).get("telegram") or {}
        if tg.get("via") == target:
            tg["via"] = pick(allow_block=False)

    @staticmethod
    def list_refs(state: dict, lid: str) -> list[Msg]:
        refs = []
        for i, rule in enumerate(state["routing"]["rules"]):
            if lid in rule["lists"]:
                refs.append(Store._rule_ref(rule, i))
        for pk, c in state["clients"].items():
            if c.get("rules_mode") == "custom":
                for i, rule in enumerate(c.get("rules") or []):
                    if lid in rule["lists"]:
                        refs.append(Store._rule_ref(rule, i, c.get("name") or pk[:8]))
        return refs


def now() -> float:
    return time.time()

"""Управление панелью из Telegram: команды и кнопки (включается в настройках уведомлений).

Бот слушает getUpdates (long polling) тем же путём, что и уведомления: напрямую или через
туннель выхода. Команды принимаются только из чата, указанного в настройках; всё остальное
молча пропускается. Менять параметры сервера из бота нельзя: токен бота — это доступ к серверу,
поэтому здесь в основном то, что легко вернуть назад; удаление клиента — только с подтверждением.

Тексты бота уходят в Telegram, а не в браузер, поэтому, как и в notify.py, каталог на четырёх
языках лежит здесь (TEXTS). Действия из бота пишутся в журнал событий панели (tg.act_*).
"""
from __future__ import annotations

import collections
import hashlib
import html
import json
import logging
import math
import os
import queue
import re
import threading
import time

from . import clbal, config, groups, limits, notify, protos, qr, tgcard, uitext
from .i18n import Msg

log = logging.getLogger("awgr.tgbot")

STATE = os.path.join(config.DATA_DIR, "tgbot.json")
POLL = 25                 # long polling: столько секунд Telegram держит запрос
PAGE = 8                  # клиентов на странице списка
ONLINE = 180              # handshake не старше — «в сети»
OLD = 600                 # сообщения старше (например, пока панель была выключена) не выполняем
ASK_TTL = 900             # сколько ждём ответа на «как назвать клиента?»
DAY = 86400
LOGO = os.path.join(os.path.dirname(__file__), "static", "icons", "tg-logo.png")   # фото главного меню
_LOGO_SUM: list[str] = []


def logo_sum() -> str:
    """Отпечаток картинки меню (один раз за запуск): по нему видно, что file_id в Telegram — от прежней."""
    if not _LOGO_SUM:
        try:
            with open(LOGO, "rb") as f:
                _LOGO_SUM.append(hashlib.sha256(f.read()).hexdigest()[:16])
        except OSError:
            _LOGO_SUM.append("")
    return _LOGO_SUM[0]
CAPTION_MAX = 1024         # длиннее подпись к фото Telegram не примет — такой экран идёт текстом
GB = 1024 ** 3
COMMANDS = ("status", "clients", "add", "exits", "route", "backup", "panel", "help")

TEXTS = {
    "ru": {
        "help": "🤖 <b>AWG Router</b>\n"
                "/status — состояние\n"
                "/clients — клиенты\n"
                "/add — новый клиент\n"
                "/exits — выходы\n"
                "/route — маршрут до адреса или домена\n"
                "/backup — резервная копия\n"
                "/panel — ссылка на панель",
        "cmd_status": "Состояние", "cmd_clients": "Клиенты", "cmd_add": "Новый клиент",
        "cmd_exits": "Выходы", "cmd_route": "Маршрут до адреса или домена",
        "cmd_backup": "Резервная копия", "cmd_help": "Команды",
        "b_status": "📊 Состояние", "b_clients": "👥 Клиенты", "b_exits": "🌐 Выходы",
        "b_route": "🧭 Маршрут", "kbd_menu": "☰ Меню",
        "kbd_off": "Управление из Telegram выключено в панели.",
        "b_add": "➕ Новый клиент", "b_backup": "💾 Копия", "b_list": "‹ Клиенты",
        "b_refresh": "🔄 Обновить", "b_on": "▶️ Включить", "b_off": "⏸ Выключить",
        "b_config": "📱 Конфиг", "b_conn": "📱 Подключение", "b_share": "🔗 Личная ссылка", "b_days": "+30 дней",
        "b_gb": "+10 ГБ", "b_client": "👤 Клиент", "b_check": "🔍 Проверить «{name}»",
        "b_update": "⬆️ Обновить до {version}", "b_update_go": "✅ Да, обновить", "b_cancel": "Отмена",
        "st_default": "⭐ По умолчанию: {out}",
        "st_balance": "⚖️ По умолчанию: балансировка",
        "cd_exit_bal": "Выход: {out} (балансировка)",
        "ex_title": "<b>🌐 Выходы</b>", "ex_up": "🟢 {name}", "ex_off": "⚪ {name} — выключен",
        "ex_down": "🔴 {name} — не работает, его трафик: {to}",
        "ex_quota": "📦 {name} — лимит исчерпан, его трафик: {to}",
        "o_direct": "напрямую", "o_block": "блокируется", "o_exit": "«{name}»", "o_direct_at": "напрямую — {addr}",
        "cl_title": "<b>👥 Клиенты</b> · {n}", "cl_empty": "Клиентов нет.",
        "cl_all": "Все",
        "dev_ask": "📱 Какое устройство?",
        "cd_online": "🟢 В сети", "cd_seen": "⚪ Был в сети {ago} назад", "cd_never": "⚪ Ещё не подключался",
        "cd_off": "⏸ Выключен", "cd_off_exp": "⏸ Выключен: истёк срок",
        "cd_off_quota": "⏸ Выключен: исчерпан лимит трафика",
        "cd_ip_p": "{proto} · адрес в туннеле: {ip}",
        "cd_srv_off": "⏸ Сервер {proto} выключен",
        "cd_dial": "↩️ Сервер сам подключается: {to}",
        "cd_ip": "Адрес в туннеле: {ip}", "cd_traffic": "📊 Трафик: {month} за месяц, {total} всего",
        "cd_until": "📅 Действует до {date}", "cd_quota_month": "📦 Лимит: {used} из {quota} за месяц",
        "cd_quota_total": "📦 Лимит: {used} из {quota} всего", "cd_exit": "Выход: {out} (как у всех)",
        "b_out": "🌐 Сменить выход", "o_inherit": "Как у всех",
        "co_title": "🌐 Выход для <b>{name}</b>",
        "co_ok": "{name} → {out}",
        "cd_app": "📱 Создан не в панели: конфиг есть только на устройстве.",
        "cd_exit_own": "Выход: {out} (свой)",
        "co_now": "Сейчас: как у всех → {out}", "co_now_p": "Сейчас: как у всех клиентов {proto} → {out}",
        "co_now_own": "Сейчас: {out} (свой)", "co_now_bal": "{out} (балансировка)",
        "co_rules": "Свои правила клиента ({n}) не меняются",
        "o_block_at": "🚫 Блокировать", "o_bal": "⚖️ Балансировка",
        "drops": "{done}, открытые соединения оборвутся", "stale": "Кнопка устарела — откройте экран заново.",
        "ago_m": "{n} мин", "ago_h": "{n} ч", "ago_d": "{n} дн.",
        "u_mb": "МБ", "u_gb": "ГБ", "u_tb": "ТБ",
        "ok_on": "▶️ «{name}» включён", "ok_off": "⏸ «{name}» выключен",
        "ok_days": "✅ «{name}» действует до {date}", "ok_gb": "✅ «{name}»: лимит {gb} ГБ",
        "sx_done": "📱 Подключение отправлено.", "sx_caption": "📲 Отсканируйте QR-код камерой телефона или откройте ссылку.",
        "sx_text": "{link}\n\nСервер и порт: <code>{at}</code>\nЛогин: <code>{login}</code>\nПароль: <code>{password}</code>\nОдной строкой: <code>{url}</code>",
        "cfg_link": "Ключ для приложения AmneziaVPN:",
        "cfg_qr_big": "Конфиг не помещается в QR-код.",
        "share": "🔗 Личная ссылка <b>{name}</b>:\n{url}",
        "np_ask": "➕ <b>{name}</b> — какой протокол?",
        "np_awg": "<b>AmneziaWG</b> — с маскировкой. Для приложений AmneziaWG и AmneziaVPN.",
        "add_ask": "Имя нового клиента:",
        "add_ok": "✅ Клиент <b>{name}</b> создан.",
        "rt_ask": "IP-адрес или домен:",
        "rt_res": "🧭 {target} ({ip}) → {out}", "rt_res_ip": "🧭 {ip} → {out}",
        "rt_rule": "Правило: список {list} ({net})", "rt_default": "Ни одно правило не подошло: выход по умолчанию",
        "rt_now": "Сейчас: {out} (выход не работает)", "rt_local": "Локальный адрес: через выходы не идёт.",
        "rt_bad": "Это не похоже на IPv4-адрес или домен.", "rt_v6": "IPv6 внутри туннеля не маршрутизируется.",
        "pr_wait": "Проверяю «{name}»…", "pr_ok": "🔍 «{name}»: выход в интернет с {ip} {cc}, {ms} мс", "pr_udp": ", UDP проходит", "pr_no_udp": ", UDP не проходит",
        "pr_fail": "🔍 «{name}» не отвечает: {error}",
        "bk_wait": "Готовлю копию…", "bk_fail": "⚠️ Копия не отправлена: {error}",
        "up_ask": "Обновить панель до {version}? Она перезапустится на несколько минут.",
        "up_started": "⬆️ Обновляю до {version}…", "up_none": "Новой версии нет: {version} — последняя.",
        "up_done": "✅ Панель обновлена до {version}.",
        "up_failed": "⚠️ Обновление не удалось, работает версия {version}.",
        "deny": "⛔ Команды — только из чата, указанного в панели.\nChat ID этого чата: <code>{chat}</code>", "deny_toast": "⛔ Нет доступа",
        "gone": "Такого клиента больше нет.", "gone_exit": "Такого выхода больше нет.",
        "fail": "⚠️ Не получилось: {error}",
        "unknown": "Нет такой команды. /help",
        "start": "🌍 VPN-сервер: <code>{host}</code>\n🌐 Выходы онлайн: {exits}\n🏷 Версия панели: {version}\n👥 Клиенты: {clients}\n🟢 Клиенты онлайн: {online}\n📶 Общий трафик: {traffic}",
        # картинки меню и «Состояния» (1.24.0, app/tgcard.py): после правки — python3 tools/tgcard_atlas.py
        "pc_server": "VPN-сервер", "pc_exits": "Выходы онлайн", "pc_version": "Версия панели",
        "pc_clients": "Клиенты", "pc_online": "Клиенты онлайн", "pc_traffic": "Общий трафик",
        "pc_of": "{n} из {total}", "pc_none": "нет",
        "ps_kernel": "модуль ядра", "ps_v4": "IPv4", "ps_v6": "IPv6", "ps_v4_wait": "определяется…",
        "ps_p_awg": "AmneziaWG", "ps_p_wg": "WireGuard", "ps_p_socks": "SOCKS5",
        "ps_off": "выключен", "ps_hand": "остановлен командой Docker", "ps_down": "не работает",
        "ps_acc_all": "интернет и локальная сеть", "ps_acc_net": "интернет", "ps_acc_local": "локальная сеть",
        "ps_port": "порт {port}", "ps_port_both": "порт {port} · TCP и UDP",
        "ps_on_awg": "Онлайн AmneziaWG", "ps_on_wg": "Онлайн WireGuard", "ps_on_socks": "Онлайн SOCKS5",
        "px_rev": "обратный", "px_called": "обратный · последний звонок: {ago} назад", "ago_s": "{n} с",
        "ps_v4_fail": "не определён", "ps_v6_none": "на сервере нет", "ps_dns": "DNS на сервере",
        "ps_dns_off": "выключен", "ps_dns_err": "не работает",
        "ps_dns_upfail": "серверы DNS не отвечают",
        "ps_uptime": "Время работы сервера", "ps_ram": "RAM", "ps_cores": "Ядра CPU",
        "ps_load": "Нагрузка CPU", "ps_online": "Клиентов онлайн",
        "ps_month": "Трафик за месяц", "ps_ok": "Работает", "ps_bad": "Сервер AmneziaWG недоступен",
        "ps_bad_wg": "Сервер WireGuard не работает",
        "ps_bad_socks": "Сервер SOCKS5 не работает",
        "ps_bad_dns": "DNS на сервере не работает",
        "ps_all_off": "Все серверы выключены",
        "ps_upd": "доступна {version}",
        "b_menu": "‹ Меню", "bk_done": "💾 Копия отправлена.", "cfg_done": "📱 Конфиг отправлен.",
        "cmd_panel": "Ссылка на панель", "b_panel": "🖥 Панель", "b_open": "🖥 Открыть панель",
        "pn_text": "🖥 <b>Панель AWG Router</b>\n{url}",
        "pn_ssh": "🖥 Панель открывается только через SSH-туннель. Запустите на своём компьютере\n"
                  "<code>ssh -N -L {lport}:127.0.0.1:{port}{sport} {user}@{host}</code>\nи откройте {url}",
        "b_delete": "🗑 Удалить", "b_delete_go": "🗑 Да, удалить",
        "del_ask_all": "Удалить клиента <b>{name}</b> и все его устройства навсегда?",
        "del_ask": "Удалить клиента <b>{name}</b> навсегда?",
        "ok_deleted": "🗑 «{name}» удалён",
        "b_server": "🗄 Сервер", "b_back_server": "‹ Сервер",
        "b_back_exits": "‹ Выходы", "sv_title": "🗄 <b>Сервер</b>",
        "st_title": "📊 <b>Панель › Сервер</b>",
        "st_panel": "🏷 Версия панели: {version}", "st_panel_up": "🏷 Версия панели: {version} (доступна {latest})",
        "st_v4": "🌐 IPv4: <code>{ip}</code>",
        "st_v6": "🌐 IPv6: <code>{ip}</code>", "st_uptime": "⏱ Время работы сервера: {time}",
        "st_v4_wait": "🌐 IPv4: определяется…",
        "st_v4_fail": "🌐 IPv4: не определён",
        "st_v6_none": "🌐 IPv6: на сервере нет",
        "st_dns_off": "🧭 DNS на сервере: выключен",
        "st_dns_on": "🧭 DNS на сервере: работает на <code>{addr}</code>, {mode}",
        "st_dns_run": "🧭 DNS на сервере: работает, {mode}",
        "st_srv": "🛡 {proto}: {what}", "st_online_p": "🟢 Онлайн {proto}: {online} из {total}",
        "st_dns_stats": "   запросов {q}, из кэша {c}",
        "st_dns_plain": "без шифрования",
        "st_dns_upfail": "   ⚠️ серверы DNS не отвечают",
        "st_dns_err": "⚠️ DNS на сервере: не работает",
        "st_ram": "🧠 RAM: {used} из {total}", "st_cores": "🖥️ Ядер CPU: {n}",
        "st_load": "📈 Нагрузка CPU: {load}", "st_online": "🟢 Клиентов онлайн: {online} из {total}",
        "st_traffic": "📶 Трафик за месяц: {size}", "st_ok": "✅ Статус: работает",
        "st_bad": "⚠️ Статус: сервер AmneziaWG недоступен", "up_dh": "{d} дн. {h} ч",
        "up_hm": "{h} ч {m} мин", "ex_direct": "Напрямую", "eo_default": "⭐ По умолчанию",
        "px_up": "работает", "px_wait": "подключается", "px_quota": "лимит исчерпан", "px_down": "не отвечает",
        "px_off": "выключен", "px_balance": "Балансировка",
        "eo_month": "📶 Трафик за месяц: {size}", "eo_direct": "🏠 Через IP этого сервера",
        "b_probe_one": "🔍 Проверить выход", "b_make_default": "⭐ Сделать по умолчанию",
        "eo_default_p": "⭐ По умолчанию у клиентов {protos}",
        "eo_rev": "↩️ Обратный", "eo_called": "↩️ Обратный, последний звонок: {ago} назад",
        "mk_title": "⭐ <b>{name}</b> — по умолчанию", "mk_who": "Для каких клиентов?",
        "mk_now": "Сейчас: {out}", "mk_now_p": "{proto} → {out}",
        "mk_bal": "Балансировка выключится.", "mk_bal_p": "Балансировка у клиентов {protos} выключится.",
        "b_mk_all": "Для всех", "b_mk_go": "✅ Да, сделать", "mk_ok": "⭐ По умолчанию: {out}",
        "b_bal_back": "⚖️ Вернуть балансировку", "b_bal_back_p": "⚖️ Вернуть балансировку · {proto}",
        "bal_ok": "⚖️ Балансировка включена",
        "me_need_link": "🤖 Откройте приглашение, которое вам прислали.\n\nНомер этого чата: <code>{chat}</code>",
        "me_bad_link": "Приглашение устарело или скопировано не целиком — попросите новое.",
        "me_gone": "🚫 Приглашение больше не действует — попросите новое.",
        "cfg_caption_wg": "📲 Отсканируйте QR в WireGuard или импортируйте файл.",
        "cd_title": "🔐 <b>Ваш доступ</b>", "cfg_caption_me": "📲 Отсканируйте QR в AmneziaWG или AmneziaVPN или импортируйте файл.", "cfg_file_me": "📄 Файл конфига для приложения",
        "me_cfg_wait": "Конфиг только что отправлен — подождите полминуты",
        "share_bot": "🤖 Приглашение в бота:\n{url}",
        "rm_expiring": "⏳ Ваш доступ закончится {date} — через {days} дн.",
        "rm_quota_warn": "⚠️ Израсходовано 90% лимита трафика: {used} из {quota}.",
        "rm_expired": "⏰ Ваш доступ выключен: закончился срок.",
        "rm_quota_month": "📦 Ваш доступ выключен до начала следующего месяца: израсходован лимит {quota} за месяц.",
        "rm_quota_total": "📦 Ваш доступ выключен: израсходован лимит трафика {quota}.",
        "rm_quota_reset": "✅ Ваш доступ снова включён: начался новый месяц.",
    },
    "en": {
        "help": "🤖 <b>AWG Router</b>\n"
                "/status — status\n"
                "/clients — clients\n"
                "/add — new client\n"
                "/exits — exits\n"
                "/route — route to an address or domain\n"
                "/backup — backup\n"
                "/panel — link to the panel",
        "cmd_status": "Status", "cmd_clients": "Clients", "cmd_add": "New client",
        "cmd_exits": "Exits", "cmd_route": "Route to an address or domain",
        "cmd_backup": "Backup", "cmd_help": "Commands",
        "b_status": "📊 Status", "b_clients": "👥 Clients", "b_exits": "🌐 Exits",
        "b_route": "🧭 Route", "kbd_menu": "☰ Menu",
        "kbd_off": "Control from Telegram is turned off in the panel.",
        "b_add": "➕ New client", "b_backup": "💾 Backup", "b_list": "‹ Clients",
        "b_refresh": "🔄 Refresh", "b_on": "▶️ Turn on", "b_off": "⏸ Turn off",
        "b_config": "📱 Config", "b_conn": "📱 Connection", "b_share": "🔗 Personal link", "b_days": "+30 days",
        "b_gb": "+10 GB", "b_client": "👤 Client", "b_check": "🔍 Check “{name}”",
        "b_update": "⬆️ Update to {version}", "b_update_go": "✅ Yes, update", "b_cancel": "Cancel",
        "st_default": "⭐ Default: {out}",
        "st_balance": "⚖️ Default: load balancing",
        "cd_exit_bal": "Exit: {out} (load balancing)",
        "ex_title": "<b>🌐 Exits</b>", "ex_up": "🟢 {name}", "ex_off": "⚪ {name} — turned off",
        "ex_down": "🔴 {name} — not working, its traffic: {to}",
        "ex_quota": "📦 {name} — limit used up, its traffic: {to}",
        "o_direct": "direct", "o_block": "blocked", "o_exit": "“{name}”", "o_direct_at": "direct — {addr}",
        "cl_title": "<b>👥 Clients</b> · {n}", "cl_empty": "No clients.",
        "cl_all": "All",
        "dev_ask": "📱 Which device?",
        "cd_online": "🟢 Online", "cd_seen": "⚪ Last seen {ago} ago", "cd_never": "⚪ Never connected",
        "cd_off": "⏸ Turned off", "cd_off_exp": "⏸ Turned off: access period ended",
        "cd_off_quota": "⏸ Turned off: traffic limit used up",
        "cd_ip_p": "{proto} · tunnel address: {ip}",
        "cd_srv_off": "⏸ The {proto} server is off",
        "cd_dial": "↩️ The server connects by itself: {to}",
        "cd_ip": "Tunnel address: {ip}", "cd_traffic": "📊 Traffic: {month} this month, {total} in all",
        "cd_until": "📅 Access until {date}", "cd_quota_month": "📦 Limit: {used} of {quota} this month",
        "cd_quota_total": "📦 Limit: {used} of {quota} in all", "cd_exit": "Exit: {out} (as everyone)",
        "b_out": "🌐 Change exit", "o_inherit": "As everyone",
        "co_title": "🌐 Exit for <b>{name}</b>",
        "co_ok": "{name} → {out}",
        "cd_app": "📱 Created outside the panel: the config exists only on the device.",
        "cd_exit_own": "Exit: {out} (own)",
        "co_now": "Now: as everyone → {out}", "co_now_p": "Now: as every {proto} client → {out}",
        "co_now_own": "Now: {out} (own)", "co_now_bal": "{out} (load balancing)",
        "co_rules": "The client's own rules ({n}) don't change",
        "o_block_at": "🚫 Block", "o_bal": "⚖️ Load balancing",
        "drops": "{done}, open connections drop", "stale": "This button is out of date — open the screen again.",
        "ago_m": "{n} min", "ago_h": "{n} h", "ago_d": "{n} d",
        "u_mb": "MB", "u_gb": "GB", "u_tb": "TB",
        "ok_on": "▶️ “{name}” is on", "ok_off": "⏸ “{name}” is off",
        "ok_days": "✅ “{name}” works until {date}", "ok_gb": "✅ “{name}”: limit {gb} GB",
        "sx_done": "📱 Connection sent.", "sx_caption": "📲 Scan the QR code with the phone's camera or open the link.",
        "sx_text": "{link}\n\nServer and port: <code>{at}</code>\nLogin: <code>{login}</code>\nPassword: <code>{password}</code>\nAs one line: <code>{url}</code>",
        "cfg_link": "Key for the AmneziaVPN app:",
        "cfg_qr_big": "The config doesn't fit into a QR code.",
        "share": "🔗 Personal link for <b>{name}</b>:\n{url}",
        "np_ask": "➕ <b>{name}</b> — which protocol?",
        "np_awg": "<b>AmneziaWG</b> — obfuscated. For the AmneziaWG and AmneziaVPN apps.",
        "add_ask": "New client's name:",
        "add_ok": "✅ Client <b>{name}</b> created.",
        "rt_ask": "IP address or domain:",
        "rt_res": "🧭 {target} ({ip}) → {out}", "rt_res_ip": "🧭 {ip} → {out}",
        "rt_rule": "Rule: list {list} ({net})", "rt_default": "No rule matched: the default exit",
        "rt_now": "Right now: {out} (the exit isn't working)", "rt_local": "A local address: it doesn't go through exits.",
        "rt_bad": "That doesn't look like an IPv4 address or a domain.", "rt_v6": "IPv6 isn't routed inside the tunnel.",
        "pr_wait": "Checking “{name}”…", "pr_ok": "🔍 “{name}”: internet via {ip} {cc}, {ms} ms", "pr_udp": ", UDP passes", "pr_no_udp": ", UDP doesn't pass",
        "pr_fail": "🔍 “{name}” doesn't answer: {error}",
        "bk_wait": "Preparing a backup…", "bk_fail": "⚠️ The backup wasn't sent: {error}",
        "up_ask": "Update the panel to {version}? It restarts for a few minutes.",
        "up_started": "⬆️ Updating to {version}…", "up_none": "No new version: {version} is the latest.",
        "up_done": "✅ The panel is updated to {version}.",
        "up_failed": "⚠️ The update failed; version {version} keeps running.",
        "deny": "⛔ Commands only from the chat set in the panel.\nThis chat's Chat ID: <code>{chat}</code>", "deny_toast": "⛔ No access",
        "gone": "This client no longer exists.", "gone_exit": "This exit no longer exists.",
        "fail": "⚠️ That didn't work: {error}",
        "unknown": "No such command. /help",
        "start": "🌍 VPN server: <code>{host}</code>\n🌐 Exits online: {exits}\n🏷 Panel version: {version}\n👥 Clients: {clients}\n🟢 Clients online: {online}\n📶 Total traffic: {traffic}",
        # картинки меню и «Состояния» (1.24.0, app/tgcard.py): после правки — python3 tools/tgcard_atlas.py
        "pc_server": "VPN server", "pc_exits": "Exits online", "pc_version": "Panel version",
        "pc_clients": "Clients", "pc_online": "Clients online", "pc_traffic": "Total traffic",
        "pc_of": "{n} of {total}", "pc_none": "none",
        "ps_kernel": "kernel module", "ps_v4": "IPv4", "ps_v6": "IPv6", "ps_v4_wait": "detecting…",
        "ps_p_awg": "AmneziaWG", "ps_p_wg": "WireGuard", "ps_p_socks": "SOCKS5",
        "ps_off": "turned off", "ps_hand": "stopped by a Docker command", "ps_down": "not running",
        "ps_acc_all": "internet and local network", "ps_acc_net": "internet", "ps_acc_local": "local network",
        "ps_port": "port {port}", "ps_port_both": "port {port} · TCP and UDP",
        "ps_on_awg": "AmneziaWG online", "ps_on_wg": "WireGuard online", "ps_on_socks": "SOCKS5 online",
        "px_rev": "reverse", "px_called": "reverse · last call: {ago} ago", "ago_s": "{n} s",
        "ps_v4_fail": "not detected", "ps_v6_none": "none on the server", "ps_dns": "DNS on the server",
        "ps_dns_off": "off", "ps_dns_err": "not working", "ps_dns_upfail": "DNS servers don't answer", "ps_uptime": "Server uptime", "ps_ram": "RAM",
        "ps_cores": "CPU cores", "ps_load": "CPU load",
        "ps_online": "Clients online", "ps_month": "Traffic this month", "ps_ok": "Running",
        "ps_bad": "AmneziaWG server unavailable",
        "ps_bad_wg": "WireGuard server isn't running",
        "ps_bad_socks": "SOCKS5 server isn't running",
        "ps_bad_dns": "DNS on the server isn't running",
        "ps_all_off": "All servers are off", "ps_upd": "{version} available",
        "b_menu": "‹ Menu", "bk_done": "💾 Backup sent.", "cfg_done": "📱 Config sent.",
        "cmd_panel": "Link to the panel", "b_panel": "🖥 Panel", "b_open": "🖥 Open the panel",
        "pn_text": "🖥 <b>AWG Router panel</b>\n{url}",
        "pn_ssh": "🖥 The panel opens only through an SSH tunnel. Run on your computer\n"
                  "<code>ssh -N -L {lport}:127.0.0.1:{port}{sport} {user}@{host}</code>\nand open {url}",
        "b_delete": "🗑 Delete", "b_delete_go": "🗑 Yes, delete",
        "del_ask_all": "Delete client <b>{name}</b> and all its devices for good?",
        "del_ask": "Delete client <b>{name}</b> for good?",
        "ok_deleted": "🗑 “{name}” deleted",
        "b_server": "🗄 Server", "b_back_server": "‹ Server",
        "b_back_exits": "‹ Exits", "sv_title": "🗄 <b>Server</b>",
        "st_title": "📊 <b>Panel › Server</b>",
        "st_panel": "🏷 Panel version: {version}", "st_panel_up": "🏷 Panel version: {version} ({latest} available)",
        "st_v4": "🌐 IPv4: <code>{ip}</code>",
        "st_v6": "🌐 IPv6: <code>{ip}</code>", "st_uptime": "⏱ Server uptime: {time}",
        "st_v4_wait": "🌐 IPv4: detecting…",
        "st_v4_fail": "🌐 IPv4: not detected",
        "st_v6_none": "🌐 IPv6: none on the server",
        "st_dns_off": "🧭 DNS on the server: off",
        "st_dns_on": "🧭 DNS on the server: running on <code>{addr}</code>, {mode}",
        "st_dns_run": "🧭 DNS on the server: running, {mode}",
        "st_srv": "🛡 {proto}: {what}", "st_online_p": "🟢 {proto} online: {online} of {total}",
        "st_dns_stats": "   {q} queries, {c} from cache",
        "st_dns_plain": "no encryption",
        "st_dns_upfail": "   ⚠️ DNS servers don't answer",
        "st_dns_err": "⚠️ DNS on the server: not working",
        "st_ram": "🧠 RAM: {used} of {total}", "st_cores": "🖥️ CPU cores: {n}",
        "st_load": "📈 CPU load: {load}", "st_online": "🟢 Clients online: {online} of {total}",
        "st_traffic": "📶 Traffic this month: {size}", "st_ok": "✅ Status: running",
        "st_bad": "⚠️ Status: AmneziaWG server unavailable", "up_dh": "{d} d {h} h",
        "up_hm": "{h} h {m} min", "ex_direct": "Direct", "eo_default": "⭐ Default",
        "px_up": "working", "px_wait": "connecting", "px_quota": "limit used up", "px_down": "not responding",
        "px_off": "turned off", "px_balance": "Load balancing",
        "eo_month": "📶 Traffic this month: {size}", "eo_direct": "🏠 Through this server's IP",
        "b_probe_one": "🔍 Check exit", "b_make_default": "⭐ Make default",
        "eo_default_p": "⭐ Default of {protos} clients",
        "eo_rev": "↩️ Reverse", "eo_called": "↩️ Reverse, last call: {ago} ago",
        "mk_title": "⭐ <b>{name}</b> — default", "mk_who": "For which clients?",
        "mk_now": "Now: {out}", "mk_now_p": "{proto} → {out}",
        "mk_bal": "Load balancing goes off.", "mk_bal_p": "Load balancing of {protos} clients goes off.",
        "b_mk_all": "For all", "b_mk_go": "✅ Yes, make default", "mk_ok": "⭐ Default: {out}",
        "b_bal_back": "⚖️ Bring load balancing back", "b_bal_back_p": "⚖️ Balancing back · {proto}",
        "bal_ok": "⚖️ Load balancing is on",
        "me_need_link": "🤖 Open the invitation you were sent.\n\nThis chat's number: <code>{chat}</code>",
        "me_bad_link": "The invitation is outdated or wasn't copied whole — ask for a new one.",
        "me_gone": "🚫 The invitation no longer works — ask for a new one.",
        "cfg_caption_wg": "📲 Scan the QR code in WireGuard, or import the file.",
        "cd_title": "🔐 <b>Your access</b>", "cfg_caption_me": "📲 Scan the QR code in AmneziaWG or AmneziaVPN, or import the file.", "cfg_file_me": "📄 Config file for the app",
        "me_cfg_wait": "The config was just sent — wait half a minute",
        "share_bot": "🤖 Invitation to the bot:\n{url}",
        "rm_expiring": "⏳ Your access ends on {date} — in {days} d.",
        "rm_quota_warn": "⚠️ 90% of the traffic limit is used: {used} of {quota}.",
        "rm_expired": "⏰ Your access is turned off: its period ended.",
        "rm_quota_month": "📦 Your access is off until the start of next month: the monthly limit of {quota} is used up.",
        "rm_quota_total": "📦 Your access is turned off: the traffic limit of {quota} is used up.",
        "rm_quota_reset": "✅ Your access is on again: a new month has started.",
    },
    "zh": {
        "help": "🤖 <b>AWG Router</b>\n"
                "/status — 状态\n"
                "/clients — 客户端\n"
                "/add — 新建客户端\n"
                "/exits — 出口\n"
                "/route — 到某地址或域名的路由\n"
                "/backup — 备份\n"
                "/panel — 面板链接",
        "cmd_status": "状态", "cmd_clients": "客户端", "cmd_add": "新建客户端",
        "cmd_exits": "出口", "cmd_route": "到某地址或域名的路由",
        "cmd_backup": "备份", "cmd_help": "命令",
        "b_status": "📊 状态", "b_clients": "👥 客户端", "b_exits": "🌐 出口",
        "b_route": "🧭 路由", "kbd_menu": "☰ 菜单",
        "kbd_off": "已在面板中关闭通过 Telegram 控制。",
        "b_add": "➕ 新建客户端", "b_backup": "💾 备份", "b_list": "‹ 客户端",
        "b_refresh": "🔄 刷新", "b_on": "▶️ 启用", "b_off": "⏸ 停用",
        "b_config": "📱 配置", "b_conn": "📱 连接", "b_share": "🔗 个人链接", "b_days": "+30 天",
        "b_gb": "+10 GB", "b_client": "👤 客户端", "b_check": "🔍 检查「{name}」",
        "b_update": "⬆️ 更新到 {version}", "b_update_go": "✅ 是的，更新", "b_cancel": "取消",
        "st_default": "⭐ 默认：{out}",
        "st_balance": "⚖️ 默认：负载均衡",
        "cd_exit_bal": "出口：{out}（负载均衡）",
        "ex_title": "<b>🌐 出口</b>", "ex_up": "🟢 {name}", "ex_off": "⚪ {name} — 已停用",
        "ex_down": "🔴 {name} — 无法工作，其流量：{to}",
        "ex_quota": "📦 {name} — 限额已用完，其流量：{to}",
        "o_direct": "直连", "o_block": "被阻止", "o_exit": "「{name}」", "o_direct_at": "直连 — {addr}",
        "cl_title": "<b>👥 客户端</b> · {n}", "cl_empty": "没有客户端。",
        "cl_all": "全部",
        "dev_ask": "📱 哪台设备？",
        "cd_online": "🟢 在线", "cd_seen": "⚪ {ago}前在线", "cd_never": "⚪ 从未连接",
        "cd_off": "⏸ 已停用", "cd_off_exp": "⏸ 已停用：使用期限已到",
        "cd_off_quota": "⏸ 已停用：流量限额已用完",
        "cd_ip_p": "{proto} · 隧道地址：{ip}",
        "cd_srv_off": "⏸ {proto} 服务器已关闭",
        "cd_dial": "↩️ 由服务器主动连接：{to}",
        "cd_ip": "隧道地址：{ip}", "cd_traffic": "📊 流量：本月 {month}，总计 {total}",
        "cd_until": "📅 有效期至 {date}", "cd_quota_month": "📦 限额：本月已用 {used}，共 {quota}",
        "cd_quota_total": "📦 限额：总计已用 {used}，共 {quota}", "cd_exit": "出口：{out}（与其他人相同）",
        "b_out": "🌐 更换出口", "o_inherit": "与其他人相同",
        "co_title": "🌐 <b>{name}</b> 的出口",
        "co_ok": "{name} → {out}",
        "cd_app": "📱 不是在面板中创建的：配置只存在于设备上。",
        "cd_exit_own": "出口：{out}（专用）",
        "co_now": "当前：与其他人相同 → {out}", "co_now_p": "当前：与所有 {proto} 客户端相同 → {out}",
        "co_now_own": "当前：{out}（专用）", "co_now_bal": "{out}（负载均衡）",
        "co_rules": "客户端自己的规则（{n} 条）不变",
        "o_block_at": "🚫 阻止", "o_bal": "⚖️ 负载均衡",
        "drops": "{done}，已打开的连接会断开", "stale": "此按钮已过期——请重新打开该界面。",
        "ago_m": "{n} 分钟", "ago_h": "{n} 小时", "ago_d": "{n} 天",
        "u_mb": "MB", "u_gb": "GB", "u_tb": "TB",
        "ok_on": "▶️ 「{name}」已启用", "ok_off": "⏸ 「{name}」已停用",
        "ok_days": "✅ 「{name}」有效期至 {date}", "ok_gb": "✅ 「{name}」：限额 {gb} GB",
        "sx_done": "📱 连接信息已发送。", "sx_caption": "📲 用手机相机扫描二维码或打开链接。",
        "sx_text": "{link}\n\n服务器和端口: <code>{at}</code>\n用户名: <code>{login}</code>\n密码: <code>{password}</code>\n单行形式: <code>{url}</code>",
        "cfg_link": "AmneziaVPN 应用的密钥：",
        "cfg_qr_big": "配置太长，无法生成二维码。",
        "share": "🔗 <b>{name}</b> 的个人链接：\n{url}",
        "np_ask": "➕ <b>{name}</b>：哪种协议？",
        "np_awg": "<b>AmneziaWG</b>：带混淆。适用于 AmneziaWG 和 AmneziaVPN 应用。",
        "add_ask": "新客户端的名称：",
        "add_ok": "✅ 客户端 <b>{name}</b> 已创建。",
        "rt_ask": "IP 地址或域名：",
        "rt_res": "🧭 {target}（{ip}）→ {out}", "rt_res_ip": "🧭 {ip} → {out}",
        "rt_rule": "规则：列表 {list}（{net}）", "rt_default": "没有匹配的规则：默认出口",
        "rt_now": "当前：{out}（该出口无法工作）", "rt_local": "本地地址：不经过出口。",
        "rt_bad": "这看起来不像 IPv4 地址或域名。", "rt_v6": "隧道内不路由 IPv6。",
        "pr_wait": "正在检查「{name}」…", "pr_ok": "🔍 「{name}」：经由 {ip} {cc} 访问互联网，{ms} 毫秒", "pr_udp": "，UDP 可通过", "pr_no_udp": "，UDP 不通",
        "pr_fail": "🔍 「{name}」无响应：{error}",
        "bk_wait": "正在准备备份…", "bk_fail": "⚠️ 备份未发送：{error}",
        "up_ask": "将面板更新到 {version}？面板会重启几分钟。",
        "up_started": "⬆️ 正在更新到 {version}…", "up_none": "没有新版本：{version} 已是最新。",
        "up_done": "✅ 面板已更新到 {version}。",
        "up_failed": "⚠️ 更新失败，仍在运行 {version} 版本。",
        "deny": "⛔ 只接受面板中所设置聊天的命令。\n此聊天的 Chat ID：<code>{chat}</code>", "deny_toast": "⛔ 无权访问",
        "gone": "该客户端已不存在。", "gone_exit": "该出口已不存在。",
        "fail": "⚠️ 操作失败：{error}",
        "unknown": "没有这个命令。/help",
        "start": "🌍 VPN 服务器：<code>{host}</code>\n🌐 在线出口：{exits}\n🏷 面板版本：{version}\n👥 客户端：{clients}\n🟢 在线客户端：{online}\n📶 总流量：{traffic}",
        # картинки меню и «Состояния» (1.24.0, app/tgcard.py): после правки — python3 tools/tgcard_atlas.py
        "pc_server": "VPN 服务器", "pc_exits": "在线出口", "pc_version": "面板版本", "pc_clients": "客户端", "pc_online": "在线客户端",
        "pc_traffic": "总流量", "pc_of": "{n} / {total}", "pc_none": "无",
        "ps_kernel": "内核模块", "ps_v4": "IPv4", "ps_v6": "IPv6", "ps_v4_wait": "正在检测…", "ps_v4_fail": "未检测到",
        "ps_p_awg": "AmneziaWG", "ps_p_wg": "WireGuard", "ps_p_socks": "SOCKS5",
        "ps_off": "已关闭", "ps_hand": "已被 Docker 命令停止", "ps_down": "未运行",
        "ps_acc_all": "互联网和本地网络", "ps_acc_net": "互联网", "ps_acc_local": "本地网络",
        "ps_port": "端口 {port}", "ps_port_both": "端口 {port} · TCP 和 UDP",
        "ps_on_awg": "AmneziaWG 在线", "ps_on_wg": "WireGuard 在线", "ps_on_socks": "SOCKS5 在线",
        "px_rev": "反向", "px_called": "反向 · 上次呼叫：{ago}前", "ago_s": "{n} 秒",
        "ps_v6_none": "服务器上没有", "ps_dns": "服务器上的 DNS", "ps_dns_off": "已关闭", "ps_dns_err": "未运行",
        "ps_dns_upfail": "DNS 服务器无响应", "ps_uptime": "服务器运行时间", "ps_ram": "内存",
        "ps_cores": "核心数", "ps_load": "处理器负载",
        "ps_online": "在线客户端", "ps_month": "本月流量", "ps_ok": "运行中", "ps_bad": "AmneziaWG 服务器不可用",
        "ps_bad_wg": "WireGuard 服务器未运行",
        "ps_bad_socks": "SOCKS5 服务器未运行",
        "ps_bad_dns": "服务器上的 DNS 未运行",
        "ps_all_off": "所有服务器均已关闭",
        "ps_upd": "可更新至 {version}",
        "b_menu": "‹ 菜单", "bk_done": "💾 备份已发送。", "cfg_done": "📱 配置已发送。",
        "cmd_panel": "面板链接", "b_panel": "🖥 面板", "b_open": "🖥 打开面板",
        "pn_text": "🖥 <b>AWG Router 面板</b>\n{url}",
        "pn_ssh": "🖥 面板只能通过 SSH 隧道打开。请在您的电脑上运行\n"
                  "<code>ssh -N -L {lport}:127.0.0.1:{port}{sport} {user}@{host}</code>\n然后打开 {url}",
        "b_delete": "🗑 删除", "b_delete_go": "🗑 是的，删除",
        "del_ask_all": "永久删除客户端 <b>{name}</b> 及其所有设备？",
        "del_ask": "永久删除客户端 <b>{name}</b>？",
        "ok_deleted": "🗑 「{name}」已删除",
        "b_server": "🗄 服务器", "b_back_server": "‹ 服务器",
        "b_back_exits": "‹ 出口", "sv_title": "🗄 <b>服务器</b>",
        "st_title": "📊 <b>面板 › 服务器</b>",
        "st_panel": "🏷 面板版本：{version}", "st_panel_up": "🏷 面板版本：{version}（可更新至 {latest}）",
        "st_v4": "🌐 IPv4：<code>{ip}</code>",
        "st_v6": "🌐 IPv6：<code>{ip}</code>", "st_uptime": "⏱ 服务器运行时间：{time}",
        "st_v4_wait": "🌐 IPv4：正在检测…",
        "st_v4_fail": "🌐 IPv4：未检测到",
        "st_v6_none": "🌐 IPv6：服务器上没有",
        "st_dns_off": "🧭 服务器上的 DNS：已关闭",
        "st_dns_on": "🧭 服务器上的 DNS：运行于 <code>{addr}</code>，{mode}",
        "st_dns_run": "🧭 服务器上的 DNS：运行中，{mode}",
        "st_srv": "🛡 {proto}：{what}", "st_online_p": "🟢 {proto} 在线：{online} / {total}",
        "st_dns_stats": "   查询 {q} 次，缓存命中 {c} 次",
        "st_dns_plain": "不加密",
        "st_dns_upfail": "   ⚠️ DNS 服务器无响应",
        "st_dns_err": "⚠️ 服务器上的 DNS：未运行",
        "st_ram": "🧠 内存：{used} / {total}", "st_cores": "🖥️ 处理器核心数：{n}",
        "st_load": "📈 处理器负载：{load}", "st_online": "🟢 在线客户端：{online} / {total}",
        "st_traffic": "📶 本月流量：{size}", "st_ok": "✅ 状态：运行中",
        "st_bad": "⚠️ 状态：AmneziaWG 服务器不可用", "up_dh": "{d} 天 {h} 小时",
        "up_hm": "{h} 小时 {m} 分钟", "ex_direct": "直连", "eo_default": "⭐ 默认",
        "px_up": "正常", "px_wait": "连接中", "px_quota": "限额已用完", "px_down": "无响应",
        "px_off": "已停用", "px_balance": "负载均衡",
        "eo_month": "📶 本月流量：{size}", "eo_direct": "🏠 通过本服务器的 IP",
        "b_probe_one": "🔍 检查出口", "b_make_default": "⭐ 设为默认",
        "eo_default_p": "⭐ {protos} 客户端的默认出口",
        "eo_rev": "↩️ 反向", "eo_called": "↩️ 反向，上次呼叫：{ago}前",
        "mk_title": "⭐ <b>{name}</b> — 设为默认", "mk_who": "用于哪些客户端？",
        "mk_now": "当前：{out}", "mk_now_p": "{proto} → {out}",
        "mk_bal": "负载均衡将关闭。", "mk_bal_p": "{protos} 客户端的负载均衡将关闭。",
        "b_mk_all": "全部", "b_mk_go": "✅ 是，设为默认", "mk_ok": "⭐ 默认：{out}",
        "b_bal_back": "⚖️ 恢复负载均衡", "b_bal_back_p": "⚖️ 恢复负载均衡 · {proto}",
        "bal_ok": "⚖️ 负载均衡已开启",
        "me_need_link": "🤖 请打开发给你的邀请。\n\n本聊天的编号：<code>{chat}</code>",
        "me_bad_link": "邀请已过期或没有完整复制——请索取新的邀请。",
        "me_gone": "🚫 此邀请已失效——请索取新的邀请。",
        "cfg_caption_wg": "📲 在 WireGuard 中扫描二维码，或导入文件。",
        "cd_title": "🔐 <b>你的访问</b>", "cfg_caption_me": "📲 在 AmneziaWG 或 AmneziaVPN 中扫描二维码，或导入文件。", "cfg_file_me": "📄 应用的配置文件",
        "me_cfg_wait": "配置刚刚发送过——请等半分钟",
        "share_bot": "🤖 机器人邀请：\n{url}",
        "rm_expiring": "⏳ 你的访问将于 {date} 到期（还剩 {days} 天）。",
        "rm_quota_warn": "⚠️ 流量限额已用掉 90%：{used} / {quota}。",
        "rm_expired": "⏰ 你的访问已停用：使用期限已到。",
        "rm_quota_month": "📦 你的访问已停用至下月初：本月 {quota} 的流量限额已用完。",
        "rm_quota_total": "📦 你的访问已停用：{quota} 的流量限额已用完。",
        "rm_quota_reset": "✅ 你的访问已重新启用：新的一个月开始了。",
    },
    "fa": {
        "help": "🤖 <b>AWG Router</b>\n"
                "/status — وضعیت\n"
                "/clients — کلاینت‌ها\n"
                "/add — کلاینت تازه\n"
                "/exits — خروجی‌ها\n"
                "/route — مسیر تا یک نشانی یا دامنه\n"
                "/backup — پشتیبان\n"
                "/panel — پیوند پنل",
        "cmd_status": "وضعیت", "cmd_clients": "کلاینت‌ها", "cmd_add": "کلاینت تازه",
        "cmd_exits": "خروجی‌ها", "cmd_route": "مسیر تا یک نشانی یا دامنه",
        "cmd_backup": "پشتیبان", "cmd_help": "فرمان‌ها",
        "b_status": "📊 وضعیت", "b_clients": "👥 کلاینت‌ها", "b_exits": "🌐 خروجی‌ها",
        "b_route": "🧭 مسیر", "kbd_menu": "☰ منو",
        "kbd_off": "کنترل از تلگرام در پنل خاموش شد.",
        "b_add": "➕ کلاینت تازه", "b_backup": "💾 پشتیبان", "b_list": "کلاینت‌ها ›",
        "b_refresh": "🔄 تازه‌سازی", "b_on": "▶️ فعال کردن", "b_off": "⏸ غیرفعال کردن",
        "b_config": "📱 پیکربندی", "b_conn": "📱 اتصال", "b_share": "🔗 پیوند شخصی", "b_days": "+۳۰ روز",
        "b_gb": "+۱۰ گیگابایت", "b_client": "👤 کلاینت", "b_check": "🔍 بررسی «{name}»",
        "b_update": "⬆️ به‌روزرسانی به {version}", "b_update_go": "✅ بله، به‌روزرسانی کن", "b_cancel": "لغو",
        "st_default": "⭐ پیش‌فرض: {out}",
        "st_balance": "⚖️ پیش‌فرض: توزیع بار",
        "cd_exit_bal": "خروجی: {out} (توزیع بار)",
        "ex_title": "<b>🌐 خروجی‌ها</b>", "ex_up": "🟢 {name}", "ex_off": "⚪ {name} — خاموش",
        "ex_down": "🔴 {name} — کار نمی‌کند، ترافیک آن: {to}",
        "ex_quota": "📦 {name} — سقف تمام شده، ترافیک آن: {to}",
        "o_direct": "مستقیم", "o_block": "مسدود", "o_exit": "«{name}»", "o_direct_at": "مستقیم — {addr}",
        "cl_title": "<b>👥 کلاینت‌ها</b> · {n}", "cl_empty": "کلاینتی نیست.",
        "cl_all": "همه",
        "dev_ask": "📱 کدام دستگاه؟",
        "cd_online": "🟢 آنلاین", "cd_seen": "⚪ آخرین اتصال {ago} پیش", "cd_never": "⚪ هنوز وصل نشده",
        "cd_off": "⏸ غیرفعال", "cd_off_exp": "⏸ غیرفعال: مدت اعتبار تمام شد",
        "cd_off_quota": "⏸ غیرفعال: سقف ترافیک تمام شد",
        "cd_ip_p": "نشانی در تونل {proto}: {ip}",
        "cd_srv_off": "⏸ سرور {proto} خاموش است",
        "cd_dial": "↩️ سرور خودش وصل می‌شود: {to}",
        "cd_ip": "نشانی در تونل: {ip}", "cd_traffic": "📊 ترافیک: {month} در این ماه، {total} در کل",
        "cd_until": "📅 معتبر تا {date}", "cd_quota_month": "📦 سقف: {used} از {quota} در این ماه",
        "cd_quota_total": "📦 سقف: {used} از {quota} در کل", "cd_exit": "خروجی: {out} (مثل بقیه)",
        "b_out": "🌐 تغییر خروجی", "o_inherit": "مثل بقیه",
        "co_title": "🌐 خروجی <b>{name}</b>",
        "co_ok": "{name} ← {out}",
        "cd_app": "📱 بیرون از پنل ساخته شده: پیکربندی فقط روی دستگاه است.",
        "cd_exit_own": "خروجی: {out} (اختصاصی)",
        "co_now": "اکنون: مثل بقیه ← {out}", "co_now_p": "اکنون: مثل همهٔ کلاینت‌های {proto} ← {out}",
        "co_now_own": "اکنون: {out} (اختصاصی)", "co_now_bal": "{out} (توزیع بار)",
        "co_rules": "قانون‌های خود کلاینت ({n}) تغییر نمی‌کنند",
        "o_block_at": "🚫 مسدود", "o_bal": "⚖️ توزیع بار",
        "drops": "{done}، اتصال‌های باز قطع می‌شوند", "stale": "این دکمه قدیمی است — صفحه را دوباره باز کنید.",
        "ago_m": "{n} دقیقه", "ago_h": "{n} ساعت", "ago_d": "{n} روز",
        "u_mb": "مگابایت", "u_gb": "گیگابایت", "u_tb": "ترابایت",
        "ok_on": "▶️ «{name}» فعال شد", "ok_off": "⏸ «{name}» غیرفعال شد",
        "ok_days": "✅ «{name}» تا {date} معتبر است", "ok_gb": "✅ «{name}»: سقف {gb} گیگابایت",
        "sx_done": "📱 اطلاعات اتصال فرستاده شد.", "sx_caption": "📲 کد QR را با دوربین گوشی اسکن کنید یا لینک را باز کنید.",
        "sx_text": "{link}\n\nسرور و درگاه: <code>{at}</code>\nنام کاربری: <code>{login}</code>\nرمز عبور: <code>{password}</code>\nدر یک خط: <code>{url}</code>",
        "cfg_link": "کلید برای برنامهٔ AmneziaVPN:",
        "cfg_qr_big": "پیکربندی در QR جا نمی‌شود.",
        "share": "🔗 پیوند شخصی <b>{name}</b>:\n{url}",
        "np_ask": "➕ \u200f<b>{name}</b> — کدام پروتکل؟",
        "np_awg": "\u200f<b>AmneziaWG</b> — با استتار. برای برنامه‌های AmneziaWG و AmneziaVPN.",
        "add_ask": "نام کلاینت تازه:",
        "add_ok": "✅ کلاینت <b>{name}</b> ساخته شد.",
        "rt_ask": "نشانی IP یا دامنه:",
        "rt_res": "🧭 {target} ({ip}) ← {out}", "rt_res_ip": "🧭 {ip} ← {out}",
        "rt_rule": "قانون: فهرست {list} ({net})", "rt_default": "هیچ قانونی جور نشد: خروجی پیش‌فرض",
        "rt_now": "اکنون: {out} (خروجی کار نمی‌کند)", "rt_local": "نشانی محلی: از خروجی‌ها نمی‌رود.",
        "rt_bad": "این شبیه نشانی IPv4 یا دامنه نیست.", "rt_v6": "IPv6 درون تونل مسیریابی نمی‌شود.",
        "pr_wait": "در حال بررسی «{name}»…", "pr_ok": "🔍 «{name}»: اینترنت از {ip} {cc}، {ms} میلی‌ثانیه", "pr_udp": "، UDP عبور می‌کند", "pr_no_udp": "، UDP عبور نمی‌کند",
        "pr_fail": "🔍 «{name}» پاسخ نمی‌دهد: {error}",
        "bk_wait": "در حال آماده کردن پشتیبان…", "bk_fail": "⚠️ پشتیبان فرستاده نشد: {error}",
        "up_ask": "پنل به {version} به‌روزرسانی شود؟ چند دقیقه دوباره راه‌اندازی می‌شود.",
        "up_started": "⬆️ در حال به‌روزرسانی به {version}…", "up_none": "نسخهٔ تازه‌ای نیست: {version} آخرین نسخه است.",
        "up_done": "✅ پنل به {version} به‌روزرسانی شد.",
        "up_failed": "⚠️ به‌روزرسانی انجام نشد؛ نسخهٔ {version} همچنان کار می‌کند.",
        "deny": "⛔ فرمان فقط از چتی که در پنل تعیین شده.\nChat ID این چت: <code>{chat}</code>", "deny_toast": "⛔ دسترسی ندارید",
        "gone": "این کلاینت دیگر وجود ندارد.", "gone_exit": "این خروجی دیگر وجود ندارد.",
        "fail": "⚠️ انجام نشد: {error}",
        "unknown": "چنین دستوری نیست. ‎/help",
        "start": "🌍 سرور VPN: <code>{host}</code>\n🌐 خروجی‌های آنلاین: {exits}\n🏷 نسخهٔ پنل: {version}\n👥 کلاینت‌ها: {clients}\n🟢 کلاینت‌های آنلاین: {online}\n📶 ترافیک کل: {traffic}",
        # картинки меню и «Состояния» (1.24.0, app/tgcard.py): после правки — python3 tools/tgcard_atlas.py
        "pc_server": "سرور VPN", "pc_exits": "خروجی‌های آنلاین", "pc_version": "نسخهٔ پنل",
        "pc_clients": "کلاینت‌ها", "pc_online": "کلاینت‌های آنلاین", "pc_traffic": "ترافیک کل",
        "pc_of": "{n} از {total}", "pc_none": "ندارد",
        "ps_kernel": "ماژول هسته", "ps_v4": "IPv4", "ps_v6": "IPv6", "ps_v4_wait": "در حال تشخیص…",
        "ps_p_awg": "AmneziaWG", "ps_p_wg": "WireGuard", "ps_p_socks": "SOCKS5",
        "ps_off": "خاموش", "ps_hand": "با فرمان Docker متوقف شده", "ps_down": "کار نمی‌کند",
        "ps_acc_all": "اینترنت و شبکهٔ محلی", "ps_acc_net": "اینترنت", "ps_acc_local": "شبکهٔ محلی",
        "ps_port": "درگاه {port}", "ps_port_both": "درگاه {port} · TCP و UDP",
        "ps_on_awg": "AmneziaWG آنلاین", "ps_on_wg": "WireGuard آنلاین", "ps_on_socks": "SOCKS5 آنلاین",
        "px_rev": "معکوس", "px_called": "معکوس · آخرین تماس: {ago} پیش", "ago_s": "{n} ثانیه",
        "ps_v4_fail": "تشخیص داده نشد", "ps_v6_none": "روی سرور نیست", "ps_dns": "DNS روی سرور",
        "ps_dns_off": "خاموش", "ps_dns_err": "کار نمی‌کند", "ps_dns_upfail": "سرورهای DNS پاسخ نمی‌دهند", "ps_uptime": "مدت کارکرد سرور", "ps_ram": "RAM",
        "ps_cores": "هسته‌های CPU", "ps_load": "بار پردازنده",
        "ps_online": "کلاینت‌های آنلاین", "ps_month": "ترافیک این ماه", "ps_ok": "در حال کار",
        "ps_bad": "سرور AmneziaWG در دسترس نیست",
        "ps_bad_wg": "سرور WireGuard کار نمی‌کند",
        "ps_bad_socks": "سرور SOCKS5 کار نمی‌کند",
        "ps_bad_dns": "DNS روی سرور کار نمی‌کند",
        "ps_all_off": "همهٔ سرورها خاموش‌اند", "ps_upd": "نسخهٔ {version} موجود است",
        "b_menu": "منو ›", "bk_done": "💾 پشتیبان فرستاده شد.", "cfg_done": "📱 پیکربندی فرستاده شد.",
        "cmd_panel": "پیوند پنل", "b_panel": "🖥 پنل", "b_open": "🖥 باز کردن پنل",
        "pn_text": "🖥 <b>پنل AWG Router</b>\n{url}",
        "pn_ssh": "🖥 پنل فقط از طریق تونل SSH باز می‌شود. روی رایانهٔ خود اجرا کنید\n"
                  "<code>ssh -N -L {lport}:127.0.0.1:{port}{sport} {user}@{host}</code>\nو {url} را باز کنید",
        "b_delete": "🗑 حذف", "b_delete_go": "🗑 بله، حذف کن",
        "del_ask_all": "کلاینت <b>{name}</b> و همهٔ دستگاه‌هایش برای همیشه حذف شود؟",
        "del_ask": "کلاینت <b>{name}</b> برای همیشه حذف شود؟",
        "ok_deleted": "🗑 «{name}» حذف شد",
        "b_server": "🗄 سرور", "b_back_server": "سرور ›",
        "b_back_exits": "خروجی‌ها ›", "sv_title": "🗄 <b>سرور</b>",
        "st_title": "📊 <b>پنل › سرور</b>",
        "st_panel": "🏷 نسخهٔ پنل: {version}", "st_panel_up": "🏷 نسخهٔ پنل: {version} (نسخهٔ {latest} موجود است)",
        "st_v4": "🌐 IPv4: <code>{ip}</code>",
        "st_v6": "🌐 IPv6: <code>{ip}</code>", "st_uptime": "⏱ مدت کارکرد سرور: {time}",
        "st_v4_wait": "🌐 IPv4: در حال تشخیص…",
        "st_v4_fail": "🌐 IPv4: تشخیص داده نشد",
        "st_v6_none": "🌐 IPv6: روی سرور نیست",
        "st_dns_off": "🧭 DNS روی سرور: خاموش",
        "st_dns_on": "🧭 DNS روی سرور: روی <code>{addr}</code> کار می‌کند، {mode}",
        "st_dns_run": "🧭 DNS روی سرور: کار می‌کند، {mode}",
        "st_srv": "🛡 {proto}: {what}", "st_online_p": "🟢 {proto} آنلاین: {online} از {total}",
        "st_dns_stats": "   {q} پرسش، {c} از حافظهٔ موقت",
        "st_dns_plain": "بدون رمزگذاری",
        "st_dns_upfail": "   ⚠️ سرورهای DNS پاسخ نمی‌دهند",
        "st_dns_err": "⚠️ DNS روی سرور: کار نمی‌کند",
        "st_ram": "🧠 RAM: {used} از {total}", "st_cores": "🖥️ هسته‌های CPU: {n}",
        "st_load": "📈 بار پردازنده: {load}", "st_online": "🟢 کلاینت‌های آنلاین: {online} از {total}",
        "st_traffic": "📶 ترافیک این ماه: {size}", "st_ok": "✅ وضعیت: در حال کار",
        "st_bad": "⚠️ وضعیت: سرور AmneziaWG در دسترس نیست", "up_dh": "{d} روز {h} ساعت",
        "up_hm": "{h} ساعت {m} دقیقه", "ex_direct": "مستقیم", "eo_default": "⭐ پیش‌فرض",
        "px_up": "کار می‌کند", "px_wait": "در حال اتصال", "px_quota": "سقف تمام شده", "px_down": "پاسخ نمی‌دهد",
        "px_off": "خاموش", "px_balance": "توزیع بار",
        "eo_month": "📶 ترافیک این ماه: {size}", "eo_direct": "🏠 از طریق IP همین سرور",
        "b_probe_one": "🔍 بررسی خروجی", "b_make_default": "⭐ پیش‌فرض کردن",
        "eo_default_p": "⭐ پیش‌فرض کلاینت‌های {protos}",
        "eo_rev": "↩️ معکوس", "eo_called": "↩️ معکوس، آخرین تماس: {ago} پیش",
        "mk_title": "⭐ <b>{name}</b> — پیش‌فرض", "mk_who": "برای کدام کلاینت‌ها؟",
        "mk_now": "اکنون: {out}", "mk_now_p": "\u200f{proto} ← {out}",
        "mk_bal": "توزیع بار خاموش می‌شود.", "mk_bal_p": "توزیع بار کلاینت‌های {protos} خاموش می‌شود.",
        "b_mk_all": "برای همه", "b_mk_go": "✅ بله، پیش‌فرض شود", "mk_ok": "⭐ پیش‌فرض: {out}",
        "b_bal_back": "⚖️ برگرداندن توزیع بار", "b_bal_back_p": "⚖️ برگرداندن توزیع بار · {proto}",
        "bal_ok": "⚖️ توزیع بار روشن شد",
        "me_need_link": "🤖 دعوتی را که برایتان فرستاده‌اند باز کنید.\n\nشمارهٔ این چت: <code>{chat}</code>",
        "me_bad_link": "دعوت قدیمی است یا کامل کپی نشده — دعوت تازه بخواهید.",
        "me_gone": "🚫 این دعوت دیگر معتبر نیست — دعوت تازه بخواهید.",
        "cfg_caption_wg": "📲 کد QR را در WireGuard اسکن کنید یا فایل را وارد کنید.",
        "cd_title": "🔐 <b>دسترسی شما</b>", "cfg_caption_me": "📲 کد QR را در AmneziaWG یا AmneziaVPN اسکن کنید یا فایل را وارد کنید.", "cfg_file_me": "📄 فایل پیکربندی برای برنامه",
        "me_cfg_wait": "پیکربندی همین الان فرستاده شد — نیم دقیقه صبر کنید",
        "share_bot": "🤖 دعوت به ربات:\n{url}",
        "rm_expiring": "⏳ دسترسی شما {date} تمام می‌شود — {days} روز دیگر.",
        "rm_quota_warn": "⚠️ ۹۰٪ از سقف ترافیک مصرف شده است: {used} از {quota}.",
        "rm_expired": "⏰ دسترسی شما خاموش شد: مهلت آن تمام شده است.",
        "rm_quota_month": "📦 دسترسی شما تا ابتدای ماه بعد خاموش است: سقف ماهانهٔ {quota} مصرف شده است.",
        "rm_quota_total": "📦 دسترسی شما خاموش شد: سقف ترافیک {quota} مصرف شده است.",
        "rm_quota_reset": "✅ دسترسی شما دوباره روشن شد: ماه تازه‌ای شروع شده است.",
    },
}


def _button_refused(e: Exception) -> bool:
    """Telegram не принял кнопку со ссылкой («Панель»), а не сохранённую картинку: отказ в file_id тоже говорит «URL»
    («wrong file identifier/HTTP URL specified») — тогда картинку надо загрузить заново (П54)."""
    s = str(e).lower()
    return "url" in s and "file identifier" not in s


def tr(lang: str, key: str, html_safe: bool = True, **params) -> str:
    """Текст бота. Параметры экранируются для parse_mode=HTML (html_safe=False — для всплывающих
    подсказок, там разметки нет)."""
    tx = TEXTS.get(lang) or TEXTS["en"]
    s = tx.get(key) or TEXTS["en"][key]

    # один проход по шаблону: имя клиента «{gb}» не должно подменяться следующим параметром
    def fill(m):
        if m.group(1) not in params:
            return m.group(0)
        v = str(params[m.group(1)])
        return html.escape(v, quote=False) if html_safe else v
    return re.sub(r"\{(\w+)\}", fill, s)


def size_parts(n: int | float, lang: str) -> tuple[str, str]:
    """Размер → (число, ключ единицы): «44,5» и u_gb. Картинке (tgcard) число и единица нужны порознь."""
    n = float(n or 0)
    if n >= 1024 ** 4:
        v, u = n / 1024 ** 4, "u_tb"
    elif n >= GB:
        v, u = n / GB, "u_gb"
    else:
        v, u = n / 1024 ** 2, "u_mb"
    s = f"{v:.0f}" if v >= 100 or u == "u_mb" else f"{v:.1f}".rstrip("0").rstrip(".")
    if lang == "ru":
        s = s.replace(".", ",")
    return s, u


def fmt_size(n: int | float, lang: str) -> str:
    s, u = size_parts(n, lang)
    return f"{s} {tr(lang, u)}"


def fmt_ago(sec: float, lang: str) -> str:
    sec = max(0, sec)
    if sec < 3600:
        return tr(lang, "ago_m", n=max(1, int(sec // 60)))
    if sec < 2 * DAY:
        return tr(lang, "ago_h", n=int(sec // 3600))
    return tr(lang, "ago_d", n=int(sec // DAY))


def fmt_uptime(sec: int | None, lang: str) -> str:
    """Время работы сервера: дни и часы, а меньше суток — часы и минуты."""
    if sec is None:
        return "—"
    sec = max(0, int(sec))
    if sec >= DAY:
        return tr(lang, "up_dh", d=sec // DAY, h=sec % DAY // 3600)
    return tr(lang, "up_hm", h=sec // 3600, m=sec % 3600 // 60)


def fmt_load(load: list[float] | None, lang: str) -> str:
    """Средняя нагрузка процессора за 1, 5 и 15 минут: «0.14 · 0.11 · 0.09» — как в подсказке строки состояния
    веб-панели (core.js). В ru десятичная запятая, как у размеров (size_parts)."""
    if not load:
        return "—"
    parts = [f"{float(x):.2f}" for x in load[:3]]
    return " · ".join(p.replace(".", ",") for p in parts) if lang == "ru" else " · ".join(parts)


def fmt_date(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


# Меню — кнопки в одном сообщении (1.12.0); всё управление открывается в нём же.
# Надписи кнопок клавиатуры внизу экрана из 1.10.0–1.11.0: у людей она остаётся до следующего /start
MENU = (("b_status", "status"), ("b_clients", "clients"), ("b_exits", "exits"), ("b_add", "add"),
        ("b_panel", "panel"), ("b_backup", "backup"))
OLD_MENU = (("kbd_menu", "menu"), ("b_route", "route"))
DENY_EVERY = 600          # «нет доступа» в один и тот же чужой чат — не чаще раза в 10 минут
# клиенты по приглашению (1.22.0): чат → {pk, tok, lang, t} в tgbot.json (не в state.json и не в копиях: чат
# подключён к этому боту, а не к панели). Ключ сверяется со «shares» на каждое сообщение.
LINKS_MAX = 5000
CLIENT_EVERY = 1.0        # запросов клиента — не чаще раза в секунду на чат
DELETE_ASK = 3600         # с: сколько ждёт ответа вопрос «Удалить клиента навсегда?»
CFG_EVERY = 30            # конфиг в чат клиента — не чаще раза в 30 с
CLIENT_LANGS = ("ru", "zh", "fa")   # язык Telegram клиента → язык бота; остальные — английский
# Напоминания клиенту в его чат (1.22.0, «Напоминать клиентам»): событие движка → текст бота. Те же события, что
# и уведомления владельцу о клиенте (limits.py ставит их один раз на срок или лимит), кроме «подключился впервые».
REMIND = {"ev.client_expiring": "rm_expiring", "ev.client_quota_warn": "rm_quota_warn",
          "ev.client_expired": "rm_expired", "ev.client_quota": "rm_quota", "ev.client_quota_reset": "rm_quota_reset"}
REMIND_MAX = 1000                     # напоминаний в очереди (больше — старые выбрасываются)
REMIND_AGE = 86400                    # не дошедшее за сутки — уже не новость
REMIND_PAUSES = (30, 60, 120, 300)    # повтор, когда Telegram недоступен
REMIND_GAP = 0.05                     # между сообщениями: предел Telegram — около 30 в секунду
REMIND_REPEAT = 3600                  # то же напоминание тому же клиенту — не чаще раза в час (отметки limits.py
                                     # не записались, например диск полон, — событие повторялось бы каждый проход)


def client_lang(frm: dict | None) -> str:
    code = str((frm or {}).get("language_code") or "").lower()
    return next((L for L in CLIENT_LANGS if code.startswith(L)), "en")


def admin_on(c: dict) -> bool:
    """Управление ботом действует: бот включён (1.23.0: «Включить бот» — главный выключатель), управление включено
    и указан числовой номер чата."""
    chat = str(c.get("chat_id") or "")
    return bool(c.get("enabled") and c.get("token") and c.get("control") and chat and not chat.startswith("@"))


def clients_on(c: dict) -> bool:
    """Клиенты по приглашению видят свой доступ и получают напоминания: бот включён и галочка клиентов стоит."""
    return bool(c.get("enabled") and c.get("token") and c.get("clients"))


def menu_action(text: str) -> str | None:
    """Кнопка клавиатуры → команда. Надписи на всех языках: язык могли сменить после её отправки;
    «☰ Меню» — кнопка из 1.10.0, «🧭 Маршрут» — из 1.10.5."""
    for tx in TEXTS.values():
        for key, cmd in MENU + OLD_MENU:
            if text == tx[key]:
                return cmd
    return None


def kb(*rows) -> dict:
    """Кнопки: строки из пар (текст, данные). Пустые строки пропускаются."""
    return {"inline_keyboard": [[{"text": t, "callback_data": d} for t, d in row] for row in rows if row]}


# уведомления о сервере, под которыми кнопка «Состояние»: там видно, какой сервер лежит и что с DNS (Ч2б2.11 — раньше под
# сообщениями о SOCKS5 и остановленном контейнере её не было)
STATUS_KEYS = ("target_lost", "server_start_failed", "target_restarted", "guard_closed", "guard_closed_wg", "guard_closed_socks",
               "wg_input_failed", "socks_input_failed", "socks_fw_failed", "awg_hand_stopped", "awg_gone", "dns_failed", "restore_cut", "in_port")


def notify_buttons(key: str, p: dict, lang: str) -> dict | None:
    """Кнопки под уведомлением (notify.Notifier.buttons_fn)."""
    pk, uid = p.get("pk"), p.get("uid")
    if key in ("exit_down", "exit_no_traffic", "exit_error") and uid:
        return kb([(tr(lang, "b_check", False, name=p.get("name", "")), "pr:" + uid)],
                  [(tr(lang, "b_exits"), "ex")])
    if key.startswith("exit_quota") and uid:
        return kb([(tr(lang, "b_exits"), "ex")])
    if key in ("client_expired", "client_expiring") and pk:
        return kb([(tr(lang, "b_days"), "d30:" + pk), (tr(lang, "b_client"), "c:" + pk)])
    if key in ("client_quota", "client_quota_warn") and pk:
        return kb([(tr(lang, "b_gb"), "g10:" + pk), (tr(lang, "b_client"), "c:" + pk)])
    if key in ("client_quota_reset", "client_first") and pk:
        return kb([(tr(lang, "b_client"), "c:" + pk)])
    if key == "update_available" and p.get("version"):
        return kb([(tr(lang, "b_update", False, version=p["version"]), "up")])
    if key in STATUS_KEYS:
        return kb([(tr(lang, "b_status"), "st")])
    return None


def vpn_key(L: str, link: str) -> str:
    """Ключ vpn:// для приложения AmneziaVPN — отдельным моноширинным блоком (ВЛ4, 1.26.0): в Telegram под ним кнопка
    «Копировать», строкой внутри сообщения на iOS его неудобно скопировать."""
    return tr(L, "cfg_link") + "\n<pre>" + html.escape(link) + "</pre>"


def whose(dev: str) -> str:
    """Первая строка подписи к QR — название устройства, когда их у клиента несколько: у присланных подряд иначе не понять, где чей
    (часть 6а). Имени клиента тут нет: это сообщение ему и пересылают."""
    return f"<b>{html.escape(dev)}</b>\n" if dev else ""


def cfg_caption(L: str, cfg: dict) -> str:
    return tr(L, "cfg_caption_wg" if cfg.get("proto") == "wg" else "cfg_caption_me")


def send_socks(token: str, cid: str, L: str, cfg: dict, via: str, dev: str = "") -> None:
    """Подключение к прокси SOCKS5 (Р28; этап 3.2, часть 5) — вместо конфига: QR ссылки и сообщение со ссылкой tg://socks (Telegram
    открывает её по нажатию сам) и всем, что вписывают в другие программы, — каждое копируется отдельно."""
    notify.send_photo(token, cid, qr.png(cfg["link"]), whose(dev) + tr(L, "sx_caption"), via, html=True)
    notify.send(token, cid, tr(L, "sx_text", **{k: cfg[k] for k in ("link", "at", "login", "password", "url")}), via, html=True)


# пометки выходов (владелец 2026-12-05): как сервер подключается к выходу; порядок в списке — этот же, внутри пометки — как на вкладке
TAGS = {"awg": "AWG", "wg": "WG", "socks": "SOCKS"}
DOTS = {"up": "🟢", "wait": "🟠", "quota": "🟠", "down": "🔴", "off": "⚪"}     # те же цвета, что у точек картинки «Выходы»


def oid(uid: str) -> str:
    """id выхода в данных кнопки рядом с ключом клиента: предел Telegram — 64 байта на кнопку, а id из копии бывает до 24 знаков
    (один такой — и Telegram отказал бы всему экрану). Длинный — отпечатком: номер туннеля после удаления выхода достаётся другому,
    и старая кнопка вела бы не туда."""
    return uid if len(uid) <= 13 else "~" + hashlib.sha256(uid.encode()).hexdigest()[:12]


class BotError(Exception):
    """Ошибка действия, понятная человеку: ключ текста бота и параметры."""

    def __init__(self, key: str, **params):
        super().__init__(key)
        self.key, self.params = key, params


class Bot:
    """Цикл getUpdates и разбор команд. ops — действия панели (их собирает app/api/telegram.py):
    тот же код, что за кнопками в браузере."""

    _at = "0"                       # где стоит список «Клиенты» («wg:1»): «‹ Клиенты» возвращает туда же
    _name_new: tuple[str, float] | None = None      # «/add Имя», а протокол ещё не выбран: (имя, когда)

    def __init__(self, store, ops, stop_ev: threading.Event | None = None):
        self.store = store
        self.ops = ops
        self.stop_ev = stop_ev or threading.Event()
        self.wake = threading.Event()
        self.state = "off"                     # off | ok | error
        self.error = None                      # str | Msg — последняя ошибка опроса
        self.last_cmd: float | None = None
        self._ask: dict | None = None          # ждём ответа: {"kind": add|route, "msg": id, "t": …, "proto": у add}
        self._denied: dict[str, float] = {}       # чужой чат → когда ответили «нет доступа»
        self._webhook_dropped = False
        self.last_chat: dict | None = None        # последний чат, написавший боту ({id, title, bot, t})
        # последние сообщения боту ({id, title, bot, t, text}): «Найти» Chat ID ищет в них код подтверждения (Л6.03)
        self.recent: collections.deque = collections.deque(maxlen=100)
        self._client_t: dict[str, float] = {}     # чат клиента → время последнего ответа (CLIENT_EVERY)
        self._cfg_t: dict[tuple, float] = {}      # (чат клиента, устройство) → когда отправили конфиг (CFG_EVERY)
        self._remind_q: queue.Queue = queue.Queue(maxsize=REMIND_MAX)
        self._reminders: collections.deque = collections.deque(maxlen=REMIND_MAX)   # не дошедшие напоминания
        self._reminded: dict[tuple, float] = {}  # (напоминание, ключ клиента) → когда поставлено (REMIND_REPEAT)
        self._st = self._load()
        # сообщение-меню (обычно одно): его правим на месте, старые удаляем; переживает перезапуск
        self._panel_msgs: list[int] = [m for m in self._st.get("panel") or [] if isinstance(m, int)]

    # ------------------------------------------------------------- состояние
    def _load(self) -> dict:
        try:
            with open(STATE) as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self) -> None:
        try:
            # 0600: в файле ключи личных ссылок клиентов (по ним открывается конфиг)
            fd = os.open(STATE + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(self._st, f)
            os.replace(STATE + ".tmp", STATE)
        except OSError as e:
            log.warning("tgbot state: %s", e)

    def view(self) -> dict:
        skew = notify.clock_skew
        return {"state": self.state, "error": self.error, "last": self.last_cmd,
                # часы сервера сбиты: на это стоит обратить внимание (вход по коду тоже от них зависит)
                "skew": round(skew) if abs(skew) >= 120 else None,
                "username": self.username(), "linked": len(self._st.get("links") or {})}

    def username(self) -> str | None:
        """Имя бота для приглашений клиентов — только пока бот работает для клиентов (его опрос идёт)."""
        me = self._st.get("me") or {}
        c = notify.cfg_of(self.store.peek(lambda st: {"settings": {"telegram": dict(
            (st.get("settings") or {}).get("telegram") or {})}}))
        if not clients_on(c) or me.get("bot") != c["token"].split(":", 1)[0]:
            return None
        name = me.get("username")
        return name if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_]{3,64}", name) else None

    def _learn_name(self, c: dict) -> None:
        """Имя бота (getMe) — один раз на токен: из него собирается приглашение t.me/<имя>?start=…"""
        bot_id = c["token"].split(":", 1)[0]
        if (self._st.get("me") or {}).get("bot") == bot_id:
            return
        me = notify._call(c["token"], "getMe", {}, via=c["via"])
        if isinstance(me, dict) and me.get("username"):
            self._st["me"] = {"bot": bot_id, "username": str(me["username"])}
            self._save()

    def _foreign(self, chat: dict, c: dict, qid: str = "") -> None:
        """Команда из чата, которого нет в настройках: не выполняем. В личном чате отвечаем
        «нет доступа» и номером этого чата — чтобы владелец сразу видел, что вписать в панель."""
        cid = str(chat.get("id", ""))
        log.info("telegram: a command from chat %s is not run: the panel listens to chat %s", cid, c.get("chat_id"))
        if qid:
            self._toast(c, qid, tr(c["lang"], "deny_toast", False))
        if chat.get("type") != "private" or time.time() - self._denied.get(cid, 0) < DENY_EVERY:
            return
        self._denied[cid] = time.time()
        try:
            notify.send(c["token"], cid, tr(c["lang"], "deny", chat=cid), c["via"],
                        {"remove_keyboard": True}, html=True)
        except notify.NotifyError as e:
            log.info("telegram: %s", e)

    # ------------------------------------------------------------- клиенты по приглашению
    def _client_send(self, c: dict, cid: str, text: str, markup: dict | None = None,
                     msg: dict | None = None) -> None:
        """Ответ в чат клиента: по кнопке — правкой того же сообщения, иначе новым."""
        mid = (msg or {}).get("message_id")
        if mid and not self._is_photo(msg):
            try:
                notify._call(c["token"], "editMessageText",
                             {"chat_id": cid, "message_id": mid, "parse_mode": "HTML", "text": text,
                              "disable_web_page_preview": True, "reply_markup": markup or {"inline_keyboard": []}},
                             via=c["via"])
                return
            except notify.NotifyError as e:
                if "not modified" in str(e):
                    return
        notify.send(c["token"], cid, text, c["via"], markup, html=True)

    def on_client(self, c: dict, chat: dict, frm: dict | None, text: str | None = None, data: str | None = None,
                  qid: str = "", msg: dict | None = None) -> None:
        """Личный чат с клиентом: /start <ключ> из приглашения привязывает чат к клиенту; дальше — его карточка
        (как личная ссылка: состояние, трафик, срок, лимит, конфиг). Ничего из панели, кроме своего."""
        cid = str(chat.get("id", ""))
        L = client_lang(frm)
        now = time.time()
        if now - self._client_t.get(cid, 0) < CLIENT_EVERY:
            if qid:
                self._toast(c, qid)
            return
        self._client_t[cid] = now
        if len(self._client_t) > LINKS_MAX:
            self._client_t = {k: v for k, v in self._client_t.items() if now - v < 60}
        links = self._st.setdefault("links", {})
        if text is not None:
            cmd, _, arg = text.partition(" ")
            if cmd.split("@", 1)[0].lower() == "/start" and arg.strip():
                tok = arg.strip()
                pk = self.ops.share_pk(tok)
                if not pk:
                    if self._may_tell(cid, now):
                        self._client_send(c, cid, tr(L, "me_bad_link"))
                    return
                links.pop(cid, None)
                links[cid] = {"pk": pk, "tok": tok, "lang": L, "t": now}
                while len(links) > LINKS_MAX:                       # самые давние привязки — первыми
                    links.pop(min(links, key=lambda k: links[k].get("t") or 0))
                self._save()
                name = (getattr(self.ops, "client_name", None) or (lambda _: ""))(pk) or pk[:8]
                self.ops.audit(Msg("ev.tg_client_linked", name=name))
                self.client_card(c, cid, L, tok)
                return
        link = links.get(cid)
        pk = self.ops.share_pk(link.get("tok")) if link else None
        if pk and pk != link.get("pk"):         # у клиента появилось второе устройство или осталось одно (#88): ссылка та же
            link["pk"] = pk
            self._save()
        if not pk:
            if link:                    # приглашение обновили или клиента удалили
                links.pop(cid, None)
                self._save()
            if qid:
                self._toast(c, qid)
            if link or self._may_tell(cid, now):      # «приглашение не действует» — один раз, при отвязке
                self._client_send(c, cid, tr(L, "me_gone" if link else "me_need_link", chat=cid))
            return
        if qid:
            self._toast(c, qid)
        if data == "me:c" or (data or "").startswith("me:d:"):
            devs = (self.ops.share_info(link["tok"], False) or {}).get("devices") or []
            x = next((x for x in devs if data == "me:d:" + x["id"]), None)
            if len(devs) > 1 and (x is None or not x["has_config"]):        # «Какое устройство?»; нажали то, которого уже нет, — снова
                self.client_devices(c, cid, L, devs, msg, x)
                self._client_t.pop(cid, None)       # следующее нажатие — сразу за этим: выбрать устройство (Ю3.05)
                return
            if data != "me:c" and not x:            # осталось одно устройство, а нажали другое: молча отдать не его — нельзя
                self.client_card(c, cid, L, link["tok"], msg)
                return
            dev = x["id"] if x else ""
            if now - self._cfg_t.get((cid, dev), 0) < CFG_EVERY:
                self._client_send(c, cid, tr(L, "me_cfg_wait"))
                return
            self._cfg_t[(cid, dev)] = now
            self.client_config(c, cid, L, link["tok"], x if len(devs) > 1 else None)
            self.client_card(c, cid, L, link["tok"])
            return
        self.client_card(c, cid, L, link["tok"], msg if data == "me:r" else None)

    def _may_tell(self, cid: str, now: float) -> bool:
        """Ответ чату без приглашения (незнакомцу) — не чаще раза в DENY_EVERY, как «нет доступа» до 1.22.0: иначе
        много таких чатов разом съели бы предел отправки бота, и уведомления владельцу задерживались бы."""
        if now - self._denied.get(cid, 0) < DENY_EVERY:
            return False
        self._denied[cid] = now
        if len(self._denied) > LINKS_MAX:
            self._denied = {k: v for k, v in self._denied.items() if now - v < DENY_EVERY}
        return True

    def client_card(self, c: dict, cid: str, L: str, tok: str, msg: dict | None = None) -> None:
        d = self.ops.share_info(tok, False)
        if not d:
            self._client_send(c, cid, tr(L, "me_gone", chat=cid))
            return
        lim = d.get("limits") or {}
        tv = d.get("traffic") or {}
        now = time.time()
        lines = [tr(L, "cd_title")]                   # без имени: его дал клиенту владелец панели, клиенту оно ни к чему
        hs = d.get("handshake") or 0
        if not d.get("enabled"):
            ao = lim.get("auto_off") or ""
            lines.append(tr(L, "cd_off_exp" if ao == "exp" else "cd_off_quota" if ao.startswith("quota:")
                            else "cd_off"))
        elif hs and now - hs < ONLINE:
            lines.append(tr(L, "cd_online"))
        else:
            lines.append(tr(L, "cd_seen", ago=fmt_ago(now - hs, L)) if hs else tr(L, "cd_never"))
        lines.append(tr(L, "cd_traffic", month=fmt_size(tv.get("month_rx", 0) + tv.get("month_tx", 0), L),
                        total=fmt_size(tv.get("total_rx", 0) + tv.get("total_tx", 0), L)))
        if lim.get("expires"):
            lines.append(tr(L, "cd_until", date=fmt_date(lim["expires"])))
        if lim.get("quota"):
            period = lim.get("period") or "month"
            used = (tv.get("month_rx", 0) + tv.get("month_tx", 0)) if period == "month" \
                else (tv.get("total_rx", 0) + tv.get("total_tx", 0))
            lines.append(tr(L, "cd_quota_" + period, used=fmt_size(used, L), quota=fmt_size(lim["quota"], L)))
        devs = d.get("devices") or [d]                # клиент из нескольких устройств: выдать можно хоть одно — кнопка есть
        gives = any(x.get("has_config") for x in devs)
        if not gives:
            lines += ["", tr(L, "cd_app")]
        row = [(tr(L, "b_refresh"), "me:r")]
        if gives:
            row.append((tr(L, "b_conn" if all(x.get("proto") == "socks" for x in devs) else "b_config"), "me:c"))
        self._client_send(c, cid, "\n".join(lines), kb(row), msg)

    def client_devices(self, c: dict, cid: str, L: str, devs: list[dict], msg: dict | None, no: dict | None = None) -> None:
        """«Какое устройство?» в чате клиента — названия те же, что на личной странице. no — нажали то, чей конфиг не выдать: почему."""
        text = tr(L, "dev_ask")
        if no:
            text += f"\n\n<b>{html.escape(no['name'])}</b>\n" + tr(L, "cd_off" if no["off"] else "cd_app")
        now = time.time()
        icon = lambda x: "⏸" if x["off"] else "🟢" if x["handshake"] and now - x["handshake"] < ONLINE else "⚪"
        self._client_send(c, cid, text, kb(*([(f"{icon(x)} {x['name']}", "me:d:" + x["id"])] for x in devs), [(tr(L, "b_cancel"), "me:r")]), msg)

    def client_config(self, c: dict, cid: str, L: str, tok: str, dev: dict | None = None) -> None:
        """dev — выбранное устройство клиента из нескольких (строка devices личной страницы)."""
        d = self.ops.share_info(tok, True, dev["id"] if dev else None) or {}
        cfg = d.get("config") if not dev or d.get("device") == dev["id"] else None      # удалили в этот миг — не чужой
        name = dev["name"] if dev else ""
        if cfg and cfg.get("proto") == "socks":
            send_socks(c["token"], cid, L, cfg, c["via"], name)
            return
        if not cfg or not cfg.get("conf"):
            self._client_send(c, cid, tr(L, "cd_app"))
            return
        caption = whose(name) + cfg_caption(L, cfg)
        try:
            notify.send_photo(c["token"], cid, qr.png(cfg["conf"]), caption, c["via"], html=True)
            caption = tr(L, "cfg_file_me")
        except qr.QRTooBig:
            caption += "\n" + tr(L, "cfg_qr_big")
        notify.send_document(c["token"], cid, cfg.get("filename") or "awg.conf", cfg["conf"].encode(), caption,
                             c["via"], html=True)
        if cfg.get("link"):
            notify.send(c["token"], cid, vpn_key(L, cfg["link"]), c["via"], html=True)

    # ------------------------------------------------------------- напоминания клиентам
    def remind(self, key: str, pk: str) -> None:
        """Событие движка о клиенте (Notifier.client_fn) → напоминание в чаты, привязанные к нему приглашением.
        Только ставит в очередь: событие приходит из прохода движка, а сеть — в потоке tgbot-remind."""
        rk = REMIND.get(key)
        if not rk or not pk:
            return
        try:            # у клиента нет чата с ботом — напоминать некому: тысяча клиентов с одним сроком не займёт очередь
            links = list((self._st.get("links") or {}).values())
            # клиент получил номер или снова стал ключом после привязки (#88) — узнать по самой ссылке; у остальных ключ не меняется
            if not any(l.get("pk") == pk or (groups.is_cid(pk) or groups.is_cid(l.get("pk"))) and self.ops.share_pk(l.get("tok")) == pk
                       for l in links):
                return
        except RuntimeError:            # чаты меняет поток опроса — тогда просто в очередь
            pass
        now = time.time()
        seen = self.__dict__.setdefault("_reminded", {})
        if now - seen.get((rk, pk), 0) < REMIND_REPEAT:
            return
        seen[(rk, pk)] = now
        if len(seen) > REMIND_MAX * 4:
            self._reminded = {k: v for k, v in seen.items() if now - v < REMIND_REPEAT}
        try:
            self._remind_q.put_nowait((rk, pk, now))
        except queue.Full:
            log.warning("telegram: reminders queue is full, a reminder is dropped")

    def _remind_loop(self) -> None:
        fails, retry_at = 0, 0.0
        while not self.stop_ev.is_set():
            wait = max(0.0, retry_at - time.monotonic()) if self._reminders else None
            try:
                self._reminders.append(list(self._remind_q.get(timeout=wait)) + [set()])
                while True:
                    self._reminders.append(list(self._remind_q.get_nowait()) + [set()])
            except queue.Empty:
                pass
            if self._reminders and time.monotonic() < retry_at:
                continue            # Telegram недоступен: новые ждут паузы вместе со старыми, а не будят повтор
            try:
                ok = self.remind_flush()
            except Exception:  # noqa: BLE001  — поток напоминаний не должен умирать
                log.exception("telegram reminders")
                ok = False
            fails = 0 if ok else fails + 1
            retry_at = 0.0 if ok else time.monotonic() + REMIND_PAUSES[min(fails - 1, len(REMIND_PAUSES) - 1)]

    def remind_flush(self, now: float | None = None) -> bool:
        """Отправить накопленные напоминания. False — Telegram недоступен, остаток ждёт повтора. Каждое — по
        настройкам и состоянию клиента сейчас: напоминания выключили, срок продлили или клиента снова включили,
        пока ждали связи, — устаревшее не отправляется."""
        c = notify.cfg_of(self.store.snapshot())
        if not clients_on(c):          # напоминания — та же галочка, что и клиенты в боте (1.23.0)
            self._reminders.clear()
            return True
        while self._reminders:
            rk, pk, ts, done = self._reminders[0]
            t = time.time() if now is None else now
            if t - ts <= REMIND_AGE:
                for cid, link in list((self._st.get("links") or {}).items()):
                    if cid in done or self.ops.share_pk(link.get("tok")) != pk:
                        continue
                    L = link.get("lang") or "en"
                    text = self._remind_text(rk, L, link["tok"], t)
                    if text:
                        try:
                            notify.send(c["token"], cid, text, c["via"], kb([(tr(L, "b_refresh"), "me:r")]),
                                        html=True)
                        except notify.NotifyError as e:
                            if e.net:
                                log.warning("telegram reminder: %s", e)
                                return False
                            log.info("telegram reminder to chat %s: %s", cid, e)   # клиент удалил чат с ботом
                        if REMIND_GAP and now is None:
                            time.sleep(REMIND_GAP)
                    done.add(cid)
            self._reminders.popleft()
        return True

    def _remind_text(self, rk: str, L: str, tok: str, now: float) -> str | None:
        """Текст напоминания по тому, что у клиента сейчас (как карточка); None — уже не к месту."""
        d = self.ops.share_info(tok, False)
        if not d:
            return None
        lim = d.get("limits") or {}
        tv = d.get("traffic") or {}
        on = bool(d.get("enabled"))
        period = lim.get("period") or "month"
        used = (tv.get("month_rx", 0) + tv.get("month_tx", 0)) if period == "month" \
            else (tv.get("total_rx", 0) + tv.get("total_tx", 0))
        exp, quota = lim.get("expires"), lim.get("quota")
        if rk == "rm_expiring":
            # срок продлили, пока ждали связи, — «скоро закончится» уже не к месту
            if not (on and exp and now < exp <= now + limits.WARN_DAYS * DAY):
                return None
            return tr(L, rk, date=fmt_date(exp), days=max(1, math.ceil((exp - now) / DAY)))
        if rk == "rm_quota_warn":
            if not (on and quota and quota * limits.WARN_SHARE <= used < quota):     # лимит подняли — тоже
                return None
            return tr(L, rk, used=fmt_size(used, L), quota=fmt_size(quota, L))
        if rk == "rm_expired":
            return None if on else tr(L, rk)
        if rk == "rm_quota":
            return None if on or not quota else tr(L, "rm_quota_" + period, quota=fmt_size(quota, L))
        if rk == "rm_quota_reset":
            return tr(L, rk) if on else None
        return None

    def start(self) -> None:
        threading.Thread(target=self._loop, name="tgbot", daemon=True).start()
        threading.Thread(target=self._remind_loop, name="tgbot-remind", daemon=True).start()

    # ------------------------------------------------------------- опрос
    def _loop(self) -> None:
        while not self.stop_ev.is_set():
            c = notify.cfg_of(self.store.snapshot())
            # бот выключен — молчит совсем (1.23.0); включён — управление и клиенты по своим галочкам: клиенты по
            # приглашению работают и без управления (тогда команды панели не принимаются ни из какого чата)
            if not (c["enabled"] and c["token"] and ((c["chat_id"] and c["control"]) or c.get("clients"))):
                self.state, self.error = "off", None
                try:
                    self._drop_commands(c)
                except Exception:  # noqa: BLE001  — поток бота не должен умирать из-за меню команд
                    log.exception("telegram bot: commands")
                self.wake.wait(10)
                self.wake.clear()
                continue
            try:
                self.poll_once(c, fresh=lambda: notify.cfg_of(self.store.snapshot()))
                if c["control"] and c["chat_id"].startswith("@"):     # настройка до 1.21.0: команды не принимаются
                    self.state, self.error = "error", Msg("err.tg_control_id")
                else:
                    self.state, self.error = "ok", None
            except notify.NotifyError as e:
                if "webhook" in str(e).lower() and self._drop_webhook(c):
                    continue
                if e.code == 409 and "webhook" not in str(e).lower():
                    # «terminated by other getUpdates request»: этого же бота читает ещё одна программа —
                    # обычно вторая панель с тем же токеном. Команды достаются то ей, то этой панели
                    e.msg = e.msg or Msg("err.tg_conflict")
                self.state, self.error = "error", e.msg or str(e)
                log.warning("telegram bot: %s", e)
                self.wake.wait(30)
                self.wake.clear()
            except Exception as e:  # noqa: BLE001
                self.state, self.error = "error", str(e)[:300]
                log.exception("telegram bot")
                self.wake.wait(30)
                self.wake.clear()

    def poll_once(self, c: dict, timeout: int = POLL, fresh=None) -> None:
        """fresh — настройки после ожидания getUpdates (поток бота: notify.cfg_of из состояния)."""
        self._set_commands(c)
        if admin_on(c):
            self._announce_update(c)
        if c.get("clients"):
            self._learn_name(c)
        bot = c["token"].split(":", 1)[0]
        if self._st.get("offset_bot") != bot:
            # другой бот (сменили токен): номера событий у него свои — со старой отметкой Telegram молча выбросил бы его
            # команды и приглашения, а панель писала бы «работает» (П28). Файл до 1.25.0 без номера — тот же бот
            if self._st.get("offset_bot") is not None:
                self._st["offset"] = 0
            self._st["offset_bot"] = bot
        ups = notify._call(c["token"], "getUpdates",
                           {"offset": int(self._st.get("offset") or 0), "timeout": timeout,
                            "allowed_updates": notify.UPDATES},
                           timeout=timeout + 15, via=c["via"])
        # пока ждали (до POLL секунд), управление могли выключить или сменить чат: команды — по настройкам сейчас
        now = fresh() if fresh else c
        same = now["token"] == c["token"]
        now = {**now, "_admin": bool(same and admin_on(now) and now["chat_id"] == c["chat_id"]),
               "_clients": bool(same and clients_on(now))}
        live = now["_admin"] or now["_clients"]
        for u in ups if isinstance(ups, list) else []:
            # отметку сохраняем до выполнения: после перезапуска команда не повторится
            self._st["offset"] = int(u.get("update_id", 0)) + 1
            self._save()
            if ch := self._seen(u):         # для «Найти» Chat ID: бот сам забирает сообщения раньше кнопки
                self.last_chat = {**ch, "bot": c["token"].split(":", 1)[0], "t": time.time()}
                self.recent.append({**self.last_chat, "text": notify.text_of(u)[:200]})
            if not live:
                continue
            try:
                self.handle(u, now)
            except Exception:  # noqa: BLE001
                log.exception("telegram update")

    def _drop_webhook(self, c: dict) -> bool:
        """На токене висит webhook (бота раньше подключали к другому сервису): пока он есть,
        Telegram не отдаёт команды через getUpdates. Управление включили в панели — значит,
        бот теперь её: снимаем webhook один раз. True — сняли, можно опрашивать снова."""
        if self._webhook_dropped:
            return False
        self._webhook_dropped = True
        try:
            notify._call(c["token"], "deleteWebhook", {"drop_pending_updates": False}, via=c["via"])
        except notify.NotifyError as e:
            log.warning("telegram: deleteWebhook: %s", e)
            return False
        log.warning("telegram: the bot had a webhook set by another service; removed it to receive commands")
        return True

    def _seen(self, u: dict) -> dict | None:
        """Чат, который годится для «Найти» Chat ID: сообщение, а не нажатие кнопки, и не от клиента по
        приглашению (ни из привязанного чата, ни само приглашение «/start <ключ>»). Иначе «Найти» могло подставить
        чат клиента, и уведомления, управление и копии с ключами ушли бы ему."""
        if "callback_query" in u:
            return None
        ch = notify.chat_of(u)
        if not ch or ch["id"] in (self._st.get("links") or {}):
            return None
        cmd, _, arg = str((u.get("message") or {}).get("text") or "").strip().partition(" ")
        if cmd.split("@", 1)[0].lower() == "/start" and arg.strip():
            return None
        return ch

    def _set_commands(self, c: dict) -> None:
        """Меню команд панели — только в чате панели (1.22.0). Раньше оно стояло у всех личных чатов бота, а
        теперь в бота пишут и клиенты: им команды панели ни к чему."""
        if not admin_on(c):
            self._drop_commands(c)
            return
        cmds = [{"command": k, "description": tr(c["lang"], "cmd_" + k, False)} for k in COMMANDS]
        # отпечаток подписей команд: новые тексты (этап 2.5, часть 2б) доходят до меню и после обновления
        words = hashlib.sha256(json.dumps(cmds, ensure_ascii=False).encode()).hexdigest()[:8]
        sig = f'v2|{c["token"][:12]}|{c["lang"]}|{c["chat_id"]}|{words}'
        old = self._st.get("cmds") or ""
        if old == sig:
            return
        if old and not old.startswith("v2|"):
            notify._call(c["token"], "deleteMyCommands", {}, via=c["via"])        # меню до 1.22.0 — у всех
        elif old.startswith("v2|") and old.split("|")[3] != c["chat_id"]:
            self._drop_chat_commands(c, old.split("|")[3])
        try:
            notify._call(c["token"], "setMyCommands",
                         {"commands": cmds, "scope": {"type": "chat", "chat_id": int(c["chat_id"])}}, via=c["via"])
        except notify.NotifyError as e:
            if e.net or e.code == 429 or e.code >= 500:
                raise                       # Telegram недоступен или занят — попробовать снова на следующем опросе
            # отказ самого Telegram: в канале меню команд не бывает («can't change commands in channel chats»),
            # у группы, ставшей супергруппой, — старый номер. Без меню бот работает; иначе опрос не начинался вовсе
            log.warning("telegram: no command menu for this chat: %s", e)
        self._st["cmds"] = sig
        self._save()

    def _drop_chat_commands(self, c: dict, chat: str) -> None:
        try:
            notify._call(c["token"], "deleteMyCommands", {"scope": {"type": "chat", "chat_id": int(chat)}},
                         via=c["via"])
        except (notify.NotifyError, ValueError) as e:
            log.info("telegram: %s", e)

    def _drop_commands(self, c: dict) -> None:
        """Управление выключили — убираем меню команд и кнопку «Меню», чтобы бот не обещал лишнего."""
        if not (self._st.get("cmds") or self._st.get("kbd")) or not c["token"]:
            return
        try:
            old = self._st.get("cmds") or ""
            if old.startswith("v2|"):
                self._drop_chat_commands(c, old.split("|")[3])
            else:
                notify._call(c["token"], "deleteMyCommands", {}, via=c["via"])
            if self._st.get("kbd") and c["chat_id"]:
                self._send(c, tr(c["lang"], "kbd_off"), {"remove_keyboard": True})
        except notify.NotifyError as e:
            log.info("telegram: %s", e)
        self._st.pop("cmds", None)
        self._st.pop("kbd", None)
        self._save()

    def _announce_update(self, c: dict) -> None:
        """После обновления, запущенного из бота, — сообщить, чем оно кончилось."""
        a = self._st.get("update")
        if not a:
            return
        s = self.ops.update_state()
        if s.get("state") == "running" and time.time() - a.get("t", 0) < 3600:
            return
        self._st.pop("update", None)
        self._save()
        if s.get("state") == "done" and self.ops.version == a.get("to"):
            self._send(c, tr(c["lang"], "up_done", version=self.ops.version))
        elif s.get("state") in ("failed", "done"):
            self._send(c, tr(c["lang"], "up_failed", version=self.ops.version))

    # ------------------------------------------------------------- отправка
    def _send(self, c: dict, text: str, markup: dict | None = None, panel: bool = False) -> dict:
        r = notify.send(c["token"], c["chat_id"], text, c["via"], markup, html=True)
        if panel:
            self._set_panel(c, r, photo=False)
        return r

    def _set_panel(self, c: dict, r, photo: bool) -> None:
        """Управление — в одном сообщении: новое становится меню, прежнее убираем."""
        if not (isinstance(r, dict) and r.get("message_id")):
            return
        if self._st.get("panel_chat") in (None, str(c["chat_id"])):
            for mid in self._panel_msgs:
                self._delete(c, mid)        # номера — из этого же чата: после смены Chat ID удалилось бы чужое (П54)
        self._panel_msgs = [r["message_id"]]
        self._st["panel"] = self._panel_msgs
        self._st["panel_chat"] = str(c["chat_id"])
        if photo:
            self._st["photo"] = r["message_id"]
        else:
            self._st.pop("photo", None)
            self._st.pop("pic", None)          # в сообщении-меню больше нет картинки
            self._st.pop("pic_sum", None)
        self._save()

    def _send_logo(self, c: dict, caption: str, markup: dict | None) -> dict:
        """Меню — фото с логотипом и подписью. Файл загружаем один раз, дальше — по file_id
        (он свой у каждого бота: другой токен — загружаем заново)."""
        fid = self._st.get("logo")
        # file_id годен, пока тот же бот и та же картинка: новый логотип в выпуске загружается заново
        if fid and self._st.get("logo_bot") == c["token"].split(":", 1)[0] and self._st.get("logo_sum") == logo_sum():
            try:
                r = notify._call(c["token"], "sendPhoto", {"chat_id": c["chat_id"], "photo": fid, "caption": caption,
                                                           "parse_mode": "HTML", "reply_markup": markup},
                                 via=c["via"])
                self._st["pic"] = "logo"
                self._set_panel(c, r, photo=True)
                return r
            except notify.NotifyError as e:
                if _button_refused(e):
                    raise                   # кнопку «Панель» не приняли — решает show_menu
                log.info("telegram: logo file_id refused (%s), uploading again", e)
        with open(LOGO, "rb") as f:
            png = f.read()
        r = notify.send_photo(c["token"], c["chat_id"], png, caption, c["via"], html=True, markup=markup,
                              filename="awg-router.png")
        sizes = (r or {}).get("photo") if isinstance(r, dict) else None
        if sizes and isinstance(sizes, list) and isinstance(sizes[-1], dict) and sizes[-1].get("file_id"):
            self._st["logo"] = sizes[-1]["file_id"]
            self._st["logo_bot"] = c["token"].split(":", 1)[0]
            self._st["logo_sum"] = logo_sum()
        self._st["pic"] = "logo"
        self._set_panel(c, r, photo=True)
        return r

    def _is_photo(self, msg: dict | None) -> bool:
        mid = (msg or {}).get("message_id")
        return bool((msg or {}).get("photo")) or (mid is not None and mid == self._st.get("photo"))

    # ------------------------------------------------------------- картинки (1.24.0)
    def _menu_info(self) -> dict:
        """Цифры главного меню: адрес VPN-сервера (как в конфигах клиентов), выходы онлайн из включённых,
        версия, клиенты и общий трафик."""
        s = self.ops.status()
        st = self.ops.snapshot()
        people = groups.people(st, self.ops.clients())
        now = time.time()
        ups = [u for u in st.get("upstreams") or [] if u.get("enabled", True)]
        vpn = getattr(self.ops, "vpn_host", None)
        tv = s.get("server_traffic") or {}
        return {"host": (vpn() if vpn else "") or self.ops.panel().get("host") or "—",
                "exits": (sum(1 for u in ups if self._exit_icon(u) == "🟢"), len(ups)),
                "version": (s.get("version") or {}).get("current") or self.ops.version,
                "clients": len(people), "online": sum(1 for x in people if self._here(x, now)),
                "bytes": tv.get("total_rx", 0) + tv.get("total_tx", 0)}

    @staticmethod
    def _card(lang: str, kind: str, d: dict) -> bytes | None:
        """PNG меню, «Состояния» или «Выходов»; не вышло (нет атласа, слова) — None, и экран уходит текстом, как до 1.24.0."""
        lang = lang if lang in TEXTS else "en"
        try:
            if kind == "menu":
                return tgcard.menu(TEXTS[lang], lang, {**d, "traffic": size_parts(d["bytes"], lang)})
            if kind == "exits":
                return tgcard.exits(TEXTS[lang], lang, d)
            return tgcard.status(TEXTS[lang], lang, d)
        except Exception as e:  # noqa: BLE001 — картинка не должна ломать меню
            log.warning("telegram %s picture: %s", kind, e)
            return None

    def _got_card(self, c: dict, kind: str, total: str, r) -> None:
        """Запомнить, какая картинка в сообщении-меню; у меню — и file_id, чтобы вернуть её без загрузки."""
        self._st["pic"] = kind
        self._st["pic_sum"] = total
        sizes = (r or {}).get("photo") if isinstance(r, dict) else None
        if kind == "menu" and sizes and isinstance(sizes, list) and isinstance(sizes[-1], dict) \
                and sizes[-1].get("file_id"):
            self._st["menu_pic"] = {"fid": sizes[-1]["file_id"], "sum": total, "bot": c["token"].split(":", 1)[0]}
        self._save()

    def _show_card(self, c: dict, kind: str, png: bytes, caption: str, markup: dict | None, msg: dict | None,
                   move: bool = False) -> None:
        """Экран-картинка: в сообщении-меню меняется сама картинка (editMessageMedia), иначе — новое сообщение.
        Та же картинка уже стоит — меняются только подпись и кнопки; та же картинка меню — уходит по file_id."""
        total = hashlib.sha256(png).hexdigest()[:16]
        mid = (msg or {}).get("message_id")
        bot = c["token"].split(":", 1)[0]
        if not move and mid and mid in self._panel_msgs and self._is_photo(msg):
            try:
                if self._st.get("pic") == kind and self._st.get("pic_sum") == total:
                    notify._call(c["token"], "editMessageCaption",
                                 {"chat_id": c["chat_id"], "message_id": mid, "caption": caption, "parse_mode": "HTML",
                                  "reply_markup": markup or {"inline_keyboard": []}}, via=c["via"])
                    return
                r = notify.edit_photo(c["token"], c["chat_id"], mid, png, caption, markup, c["via"],
                                      filename=f"awg-router-{kind}.png")
                self._got_card(c, kind, total, r)
                return
            except notify.NotifyError as e:
                if "not modified" in str(e):
                    return
                if _button_refused(e):
                    raise                   # кнопку «Панель» не приняли — решает show_menu
                log.info("telegram: picture not replaced in place (%s), sending anew", e)
        mp = self._st.get("menu_pic") or {}
        if kind == "menu" and mp.get("sum") == total and mp.get("bot") == bot:
            try:
                r = notify._call(c["token"], "sendPhoto", {"chat_id": c["chat_id"], "photo": mp["fid"], "caption": caption,
                                                           "parse_mode": "HTML", "reply_markup": markup}, via=c["via"])
                self._st["pic"], self._st["pic_sum"] = kind, total
                self._set_panel(c, r, photo=True)
                return
            except notify.NotifyError as e:
                if _button_refused(e):
                    raise
                log.info("telegram: menu picture file_id refused (%s), uploading again", e)
        r = notify.send_photo(c["token"], c["chat_id"], png, caption, c["via"], html=True, markup=markup,
                              filename=f"awg-router-{kind}.png")
        self._got_card(c, kind, total, r)
        self._set_panel(c, r, photo=True)

    def _menu_back(self, c: dict, mid, text: str, markup: dict | None) -> bool:
        """Экран, который не картинка, ушёл из «Состояния»: в сообщение возвращается картинка меню (по file_id,
        если она того же бота, иначе рисуется заново) с текстом экрана в подписи. False — не вышло."""
        mp = self._st.get("menu_pic") or {}
        try:
            if mp.get("fid") and mp.get("bot") == c["token"].split(":", 1)[0]:
                notify.edit_photo(c["token"], c["chat_id"], mid, None, text, markup, c["via"], fid=mp["fid"])
                self._st["pic"], self._st["pic_sum"] = "menu", mp.get("sum")
                self._save()
                return True
            png = self._card(c["lang"], "menu", self._menu_info())
            if png is None:
                return False
            r = notify.edit_photo(c["token"], c["chat_id"], mid, png, text, markup, c["via"],
                                  filename="awg-router-menu.png")
            self._got_card(c, "menu", hashlib.sha256(png).hexdigest()[:16], r)
            return True
        except notify.NotifyError as e:
            log.info("telegram: menu picture not restored (%s)", e)
            return False

    def _delete(self, c: dict, mid) -> None:
        try:
            notify._call(c["token"], "deleteMessage", {"chat_id": c["chat_id"], "message_id": mid}, via=c["via"])
        except notify.NotifyError:
            pass       # старше 48 часов или уже удалено

    def _show(self, c: dict, text: str, markup: dict | None, msg: dict | None) -> None:
        """Экран меню: если кнопку нажали в сообщении-меню — меняем его на месте."""
        mid = (msg or {}).get("message_id")
        photo = self._is_photo(msg)
        # меню-фото: экраны меняют подпись под логотипом; слишком длинный экран — текстом
        if mid and mid in self._panel_msgs and not (photo and len(_plain(text)) > CAPTION_MAX):
            # над остальными экранами — картинка меню (1.24.0): из «Состояния» она возвращается
            if photo and self._st.get("pic") not in (None, "menu", "logo") and \
                    self._menu_back(c, mid, text, markup or {"inline_keyboard": []}):
                return
            p = {"chat_id": c["chat_id"], "message_id": mid, "parse_mode": "HTML",
                 "reply_markup": markup or {"inline_keyboard": []}}
            if photo:
                p["caption"] = text
            else:
                p.update(text=text, disable_web_page_preview=True)
            try:
                notify._call(c["token"], "editMessageCaption" if photo else "editMessageText", p, via=c["via"])
                return
            except notify.NotifyError as e:
                if "not modified" in str(e):
                    return
        self._send(c, text, markup, panel=True)

    def _toast(self, c: dict, qid: str, text: str = "") -> None:
        try:
            notify._call(c["token"], "answerCallbackQuery",
                         {"callback_query_id": qid, "text": text[:190]}, via=c["via"])
        except notify.NotifyError:
            pass       # кнопку нажали давно — подсказка уже не нужна

    # ------------------------------------------------------------- разбор
    @staticmethod
    def allowed(chat: dict, c: dict) -> bool:
        """Команды — только из чата с тем числовым ID, что указан в панели. По @имени — нет: имя можно
        сменить, и освободившееся займёт другой человек; в группе с @именем пишут все её участники."""
        want = str(c.get("chat_id") or "")
        if not want or not chat or want.startswith("@"):
            return False
        return str(chat.get("id")) == want

    def handle(self, u: dict, c: dict) -> None:
        admin = c.get("_admin", bool(c.get("control")))
        clients = c.get("_clients", bool(c.get("clients")))
        if "callback_query" in u:
            q = u["callback_query"]
            msg = q.get("message") or {}
            chat = msg.get("chat") or {}
            data = str(q.get("data") or "")
            if admin and self.allowed(chat, c):
                self.last_cmd = time.time()
                self.on_button(c, data, q.get("id", ""), msg)
            elif clients and chat.get("type") == "private" and data.startswith("me:"):
                self.on_client(c, chat, q.get("from"), data=data, qid=q.get("id", ""), msg=msg)
            elif chat and admin:
                self._foreign(chat, c, q.get("id", ""))
            return
        m = u.get("message") or {}
        if self._migration(m, c):
            return
        if (m.get("from") or {}).get("is_bot") or not m.get("chat"):
            return
        if not (admin and self.allowed(m["chat"], c)):
            text = (m.get("text") or "").strip()
            if clients and m["chat"].get("type") == "private":
                if text:
                    self.on_client(c, m["chat"], m.get("from"), text=text)
            elif admin and (text.startswith("/") or menu_action(text)):
                self._foreign(m["chat"], c)
            return
        # возраст — по часам Telegram (Date его ответа), а не сервера: те бывают сбиты
        age = time.time() - notify.clock_skew - (m.get("date") or 0)
        if m.get("date") and age > OLD:
            log.info("telegram: a message from %d s ago is skipped (sent while the panel was off)", int(age))
            return
        text = (m.get("text") or "").strip()
        if not text:
            return
        self.last_cmd = time.time()
        action = menu_action(text)
        if action:
            self._ask = None
            self.on_command(c, action, "")
            return
        if text.startswith("/"):
            cmd, _, arg = text[1:].partition(" ")
            self._ask = None
            self.on_command(c, cmd.split("@", 1)[0].lower(), arg.strip())
            return
        ask = self._ask
        reply_to = (m.get("reply_to_message") or {}).get("message_id")
        if ask and time.time() - ask["t"] < ASK_TTL and (reply_to in (None, ask["msg"])):
            self._ask = None
            if ask.get("msg"):
                self._delete(c, ask["msg"])          # вопрос «как назвать?» больше не нужен
            if ask["kind"] == "add":
                self._guard(c, self.do_add, text, ask.get("proto") or "awg")
            else:
                self._guard(c, self.do_route, text)
            return
        if m["chat"].get("type") != "private" and not self._to_me(m, text):
            return          # в группе бот видит и разговор людей: меню — только на обращение к нему
        self.on_command(c, "menu", "")

    def _to_me(self, m: dict, text: str) -> bool:
        """Сообщение в группе обращено к боту: упоминание @имени или ответ на его сообщение."""
        name = (self._st.get("me") or {}).get("username")
        if name and ("@" + str(name).lower()) in text.lower():
            return True
        return bool(((m.get("reply_to_message") or {}).get("from") or {}).get("is_bot"))

    @staticmethod
    def _migration(m: dict, c: dict) -> bool:
        """Служебное сообщение «группа стала супергруппой» — из чата настроек (старый номер) или из новой
        супергруппы (с указанием старого): новый номер — в настройки, иначе команды и уведомления пропадут."""
        chat = str((m.get("chat") or {}).get("id", ""))
        want = str(c.get("chat_id") or "")
        old = new = None
        if m.get("migrate_to_chat_id") and chat == want:
            old, new = want, str(m["migrate_to_chat_id"])
        elif m.get("migrate_from_chat_id") and str(m["migrate_from_chat_id"]) == want:
            old, new = want, chat
        if not (old and new):
            return False
        if notify.on_migrate:
            notify.on_migrate(old, new)
        return True

    def _guard(self, c: dict, fn, *args) -> None:
        try:
            fn(c, *args)
        except BotError as e:
            self._send(c, tr(c["lang"], e.key, **e.params))
        except Exception as e:  # noqa: BLE001
            log.warning("telegram action: %s", e)
            self._send(c, tr(c["lang"], "fail", error=self._err(e, c["lang"])))

    @staticmethod
    def _err(e, lang: str = "en") -> str:
        """Ошибка для человека: фраза панели на языке бота (тексты из i18n.js), а не её ключ."""
        m = e if isinstance(e, Msg) else getattr(e, "detail", None) or getattr(e, "msg", None)
        if isinstance(m, Msg):
            return uitext.text(lang, m)[:300]
        return str(e)[:300]

    def on_command(self, c: dict, cmd: str, arg: str) -> None:
        self._drop_keyboard(c)
        if cmd in ("start", "menu"):
            self._guard(c, self.show_menu, None)
        elif cmd == "help":
            self._show(c, tr(c["lang"], "help"), kb(self._back(c)), None)
        elif cmd == "panel":
            self._guard(c, self.show_panel, None)
        elif cmd == "status":
            self._guard(c, self.show_status, None)
        elif cmd == "clients":
            self._guard(c, self.show_clients, "0", None)
        elif cmd == "exits":
            self._guard(c, self.show_exits, None)
        elif cmd == "add":
            self._guard(c, self.new_client, None, arg)
        elif cmd == "route":
            if arg:
                self._guard(c, self.do_route, arg)
            else:
                self.ask(c, "route")
        elif cmd == "backup":
            self._guard(c, self.do_backup)
        else:
            self._guard(c, self.show_menu, None, tr(c["lang"], "unknown"))

    def ask(self, c: dict, kind: str, **more) -> None:
        self._ask_off(c)
        r = notify.send(c["token"], c["chat_id"], tr(c["lang"], "add_ask" if kind == "add" else "rt_ask"),
                        c["via"], {"force_reply": True, "input_field_placeholder": "…"}, html=True)
        self._ask = {"kind": kind, "msg": (r or {}).get("message_id"), "t": time.time(), **more}

    def on_button(self, c: dict, data: str, qid: str, msg: dict) -> None:
        L = c["lang"]
        op, _, arg = data.partition(":")
        toast = ""
        try:
            if op in ("m", "x"):
                self.show_menu(c, msg)
            elif op == "pn":
                self.show_panel(c, msg)
            elif op == "sv":
                self.show_server(c, msg)
            elif op == "st":
                self.show_status(c, msg)
            elif op == "cl":
                self.show_clients(c, arg, msg)
            elif op == "c":
                self.show_client(c, arg, msg)
            elif op in ("on", "off"):
                cl = self._client_now(arg)
                self.ops.set_enabled(arg, op == "on")
                self.ops.audit(Msg("tg.act_" + op, name=cl["name"]))
                toast = tr(L, "ok_" + op, False, name=cl["name"])
                self.show_client(c, arg, msg)
            elif op == "d30":
                toast = self.do_days(c, arg)
                self.show_client(c, arg, msg)
            elif op == "g10":
                toast = self.do_gb(c, arg)
                self.show_client(c, arg, msg)
            elif op == "cfg":
                cl = self._client(arg)
                dev = next((d for d in cl["devs"] if d["public_key"] == arg), None if cl["group"] else cl["devs"][0])
                if not dev:                         # номер клиента из нескольких устройств — сначала «Какое?»
                    self.show_devices(c, cl, msg)
                elif not dev.get("has_config"):
                    raise BotError("cd_app")
                else:
                    self._toast(c, qid)
                    qid = ""
                    # название, равное имени клиента (первое устройство создаётся с ним), — протоколом, как на личной странице
                    name = "" if not cl["group"] else dev["device"] if dev["device"] != cl["name"] else protos.TITLE[dev.get("proto") or "awg"]
                    done = self.send_config(c, dev["public_key"], name)
                    self.show_client(c, cl["id"], None, tr(L, done))       # меню — под файлами
            elif op == "sh":
                self.show_client(c, arg, msg, self.do_share(c, arg))
            elif op == "dl":
                self.ask_delete(c, arg, msg)
            elif op == "dlgo":
                # вопрос старше часа: за это время ключ мог стать другим клиентом (Ю3.07); 0 — сообщения Telegram уже не помнит
                asked = msg or {"date": 0}
                if time.time() - (asked.get("edit_date") or asked.get("date", time.time())) > DELETE_ASK:
                    raise BotError("stale")
                toast = self.do_delete(c, arg)
                self.show_clients(c, self._at, msg)
            elif op == "co":                # выбор личного выхода клиента (кнопка «Выход» на карточке)
                self.show_client_out(c, arg, msg)
            elif op == "cs":
                out, _, pk = arg.rpartition(":")     # pk без «:» — разбор однозначен
                toast = self.do_client_out(c, pk, out)
                self.show_client(c, pk, msg)
            elif op == "mk":                # «Сделать по умолчанию» → «Для каких клиентов?»: этот экран и есть подтверждение
                self.show_make_default(c, arg, msg)
            elif op == "mg":
                who, _, uid = arg.partition(":")
                toast = self.do_default(c, uid, who)
                self.show_exit(c, uid, msg)
            elif op == "bb":
                toast = self.do_balance_back(c, arg)
                self.show_exits(c, msg)
            elif op == "add":
                self.new_client(c, msg)
            elif op == "np":                # «Новый клиент» → какой протокол
                if arg not in self.ops.protos_on(self.ops.snapshot()):
                    raise BotError("stale")
                self._toast(c, qid)             # создание ждёт сервер до 20 с
                qid = ""
                self._name_or_add(c, arg)
            elif op == "nx":
                self._ask_off(c)
                self.show_clients(c, self._at, msg)
            elif op == "rt":
                self.ask(c, "route")
            elif op == "ex":
                self.show_exits(c, msg)
            elif op == "eo":
                self.show_exit(c, arg, msg)
            elif op == "pr":
                self._toast(c, qid, tr(L, "pr_wait", False, name=self._exit_name(arg, L)))
                qid = ""
                self.show_exit(c, arg, msg, self.do_probe(c, arg))
            elif op == "df":                # «Сделать основным» в сообщениях до 1.27.0: протоколов не знает — ничего не меняет
                self.show_exit(c, arg.removeprefix("up:"), msg)
            elif op == "bk":
                self._toast(c, qid, tr(L, "bk_wait", False))
                qid = ""
                self.do_backup(c)
            elif op == "up":
                self.ask_update(c, msg)
            elif op == "upgo":
                self.do_update(c, msg)
        except BotError as e:
            toast = tr(L, e.key, False, **e.params)
            if not qid:              # на кнопку уже ответили — ошибку пишем сообщением
                self._send(c, tr(L, e.key, **e.params))
        except Exception as e:  # noqa: BLE001
            log.warning("telegram button %s: %s", op, e)
            toast = tr(L, "fail", False, error=self._err(e, L))
            if not qid:
                self._send(c, tr(L, "fail", error=self._err(e, L)))
        if qid:
            self._toast(c, qid, toast)

    # ------------------------------------------------------------- экраны
    def _drop_keyboard(self, c: dict) -> None:
        """Клавиатуру внизу экрана (1.10.0–1.11.0) убирает только сообщение с remove_keyboard:
        отправляем его и сразу удаляем — клавиатура уходит, в чате ничего не остаётся."""
        if not self._st.get("kbd"):
            return
        try:
            r = notify.send(c["token"], c["chat_id"], "⌨️", c["via"], {"remove_keyboard": True})
            if isinstance(r, dict) and r.get("message_id"):
                self._delete(c, r["message_id"])
        except notify.NotifyError as e:
            log.info("telegram: %s", e)
            return
        self._st.pop("kbd", None)
        self._save()

    def _back(self, c: dict) -> list:
        return [(tr(c["lang"], "b_menu"), "m")]

    def _back_server(self, c: dict) -> list:
        return [(tr(c["lang"], "b_back_server"), "sv")]

    def _menu_kb(self, c: dict) -> dict:
        L = c["lang"]
        b = lambda key, data: {"text": tr(L, key, False), "callback_data": data}
        # «Обновить» — заново читает цифры в шапке меню. Кнопки «Панель» нет (владелец 2026-11-29): ссылка на панель —
        # командой /panel; «pn» под старыми сообщениями меню по-прежнему открывает её экран
        return {"inline_keyboard": [[b("b_server", "sv"), b("b_clients", "cl:0")],
                                    [b("b_backup", "bk"), b("b_refresh", "m")]]}

    def show_menu(self, c: dict, msg: dict | None, note: str = "", move: bool = False) -> None:
        """Главное меню: картинка с цифрами и кнопки «Сервер», «Клиенты», «Копия», «Обновить»."""
        # адрес сервера — видно, какой это сервер, если ботов несколько
        L = c["lang"]
        d = self._menu_info()
        up, total = d["exits"]
        # картинка с цифрами (1.24.0), подпись — только заметка («Копия отправлена»); текст — если картинки нет
        png = self._card(L, "menu", d)
        text = tr(L, "start", host=d["host"], exits=tr(L, "pc_of", n=up, total=total) if total else tr(L, "pc_none"),
                  version=d["version"], clients=d["clients"], online=d["online"], traffic=fmt_size(d["bytes"], L))
        text += f"\n\n{note}" if note else ""

        def show(c_, t_, m_):
            if png is not None:
                self._show_card(c_, "menu", png, note, m_, msg, move)
                return
            mid = (msg or {}).get("message_id")
            if not move and mid in self._panel_msgs and self._is_photo(msg):
                self._show(c_, t_, m_, msg)          # меню уже фото — меняем подпись на месте
                return
            try:
                self._send_logo(c_, t_, m_)          # фото с логотипом новым сообщением
            except OSError as e:
                log.warning("telegram logo: %s", e)
                self._send(c_, "<b>AWG Router</b>\n" + t_, m_, panel=True)
        show(c, text, self._menu_kb(c))

    def show_panel(self, c: dict, msg: dict | None) -> None:
        L = c["lang"]
        p = self.ops.panel()
        if p.get("ssh"):
            # порт ниже 1024 (443) на своём компьютере и в Termux открывает только root: там — другой, 8443
            lport = p["port"] if p["port"] >= 1024 else p["port"] + 8000
            self._show(c, tr(L, "pn_ssh", url=p["url"].replace(f":{p['port']}/", f":{lport}/", 1), port=p["port"], lport=lport, host=p.get("host") or "SERVER_IP",
                          user=p.get("user") or "root", sport=f' -p {p["sport"]}' if p.get("sport") else ""),
                       kb(self._back(c)), msg)
            return
        text = tr(L, "pn_text", url=p["url"])
        try:
            self._show(c, text, {"inline_keyboard": [[{"text": tr(L, "b_open", False), "url": p["url"]}],
                                                     [{"text": tr(L, "b_menu", False), "callback_data": "m"}]]}, msg)
        except notify.NotifyError as e:
            log.info("telegram: panel button refused (%s), sending the link only", e)
            self._show(c, text, kb(self._back(c)), msg)

    def out_label(self, c: dict, out, st: dict) -> str:
        """Выход из настроек ('direct' | 'direct@<адрес>' | 'block' | 'up:<id>') или фактический (номер туннеля)."""
        L = c["lang"]
        if out == "direct" or out == "direct@system":
            return tr(L, "o_direct")
        if isinstance(out, str) and out.startswith("direct@"):      # «Напрямую — адрес» (1.25.0)
            return tr(L, "o_direct_at", False, addr=out[7:])
        if out == "block":
            return tr(L, "o_block")
        for u in st.get("upstreams", []):
            if out == "up:" + u["id"] or out == u.get("num"):
                # без экранирования: подпись идёт параметром в tr, который экранирует сам (иначе «&amp;»; П54)
                return tr(L, "o_exit", False, name=u["name"])
        return str(out)

    def show_server(self, c: dict, msg: dict | None) -> None:
        """Раздел «Сервер»: состояние и выходы. Под картинкой меню — без подписи, только кнопки (ВЛ1, 1.26.0: адрес
        панели — командой /panel); меню текстом (картинок нет) — заголовок «Сервер»."""
        L = c["lang"]
        photo = self._is_photo(msg) and (msg or {}).get("message_id") in self._panel_msgs   # подпись меняется на месте
        self._show(c, "" if photo else tr(L, "sv_title"),
                   kb([(tr(L, "b_status"), "st"), (tr(L, "b_exits"), "ex")], self._back(c)), msg)

    def show_status(self, c: dict, msg: dict | None) -> None:
        L = c["lang"]
        s = self.ops.status()
        h = self.ops.host_info()
        people = groups.people(self.ops.snapshot(), self.ops.clients())
        now = time.time()
        online = sum(1 for x in people if self._here(x, now))
        v = s.get("version") or {}
        cur = v.get("current") or self.ops.version
        upd = bool(v.get("available") and v.get("latest"))
        mem = h.get("memory")
        tv = s.get("server_traffic") or {}
        servers = h.get("servers") or {}
        on = self._online_by_proto(people, servers, now)
        lines = [tr(L, "st_title"),
                 tr(L, "st_panel_up", version=cur, latest=v["latest"]) if upd else tr(L, "st_panel", version=cur),
                 *(self._srv_line(L, p, v) for p, v in servers.items()),
                 tr(L, "st_v4", ip=h["v4"]) if h.get("v4") else
                 tr(L, "st_v4_fail" if h.get("v4_state") == "failed" else "st_v4_wait"),
                 tr(L, "st_v6", ip=h["v6"]) if h.get("v6") else tr(L, "st_v6_none"),
                 *self._dns_lines(L, h.get("dns")),
                 tr(L, "st_uptime", time=fmt_uptime(h.get("uptime"), L)),
                 tr(L, "st_cores", n=h.get("cores") or "—"),
                 tr(L, "st_load", load=fmt_load(h.get("load"), L)),
                 tr(L, "st_ram", used=fmt_size(mem[0], L) if mem else "—", total=fmt_size(mem[1], L) if mem else "—"),
                 *([tr(L, "st_online_p", proto=protos.TITLE[p], online=n, total=t) for p, (n, t) in on.items()]
                   or [tr(L, "st_online", online=online, total=len(people))]),
                 tr(L, "st_traffic", size=fmt_size(tv.get("month_rx", 0) + tv.get("month_tx", 0), L)),
                 self._server_line(L, s)]
        rows = []
        if upd:
            rows.append([(tr(L, "b_update", False, version=v["latest"]), "up")])
        rows.append([(tr(L, "b_refresh"), "st")] + self._back_server(c))
        png = self._card(L, "status", {
            "ok": bool(s.get("server_ok")), "bad": s.get("server_bad"), "all_off": bool(s.get("all_off")), "version": cur, "latest": v["latest"] if upd else None,
            "servers": servers, "online_by": on,
            "v4": h.get("v4"), "v4_state": h.get("v4_state"), "v6": h.get("v6"), "dns": h.get("dns"),
            "uptime": h.get("uptime"), "memory": (size_parts(mem[0], L), size_parts(mem[1], L)) if mem else None,
            "cores": h.get("cores"), "load": fmt_load(h.get("load"), L),
            "online": online, "total": len(people),
            "month": size_parts(tv.get("month_rx", 0) + tv.get("month_tx", 0), L)})
        if png is not None:
            self._show_card(c, "status", png, "", kb(*rows), msg)
        else:
            self._show(c, "\n".join(lines), kb(*rows), msg)

    @staticmethod
    def _server_line(L: str, s: dict) -> str:
        """Итог «Состояния» текстом: работает, какой сервер лежит или выключены все (то же, что пометка на картинке)."""
        if s.get("server_ok"):
            return tr(L, "st_ok")
        bad = s.get("server_bad")
        if bad in ("wg", "socks", "dns"):
            return "⚠️ " + tr(L, "ps_bad_" + bad)
        return "⏸ " + tr(L, "ps_all_off") if s.get("all_off") and not bad else tr(L, "st_bad")

    def _online_by_proto(self, people: list, servers: dict, now: float) -> dict[str, tuple[int, int]]:
        """«Онлайн» по протоколам (Р23, Р29): {протокол: (в сети, всего)} включённых; включён один — пусто: строка одна, без имени.
        Считаются клиенты, у кого есть устройство этого протокола, — как на фильтрах списка; «в сети» — этим устройством."""
        ps = [p for p, v in servers.items() if v.get("state") != "off"]
        if len(ps) < 2:
            return {}
        out = {}
        for p in ps:
            mine = [[d for d in x["devs"] if (d.get("proto") or "awg") == p] for x in people if p in x["ps"]]
            out[p] = (sum(1 for ds in mine if any(self._online(d, now) for d in ds)), len(mine))
        return out

    @staticmethod
    def _srv_line(L: str, p: str, v: dict) -> str:
        """Строка сервера протокола текстом — то же, что на картинке (tgcard.server_words)."""
        words = [w if kind == "a" else tr(L, w) for kind, w in tgcard.server_words(p, v)]
        if v.get("port") and v.get("state") == "on":
            words.append(tr(L, "ps_port_both" if p == "socks" else "ps_port", port=v["port"]))
        return tr(L, "st_srv", proto=protos.TITLE[p], what=" · ".join(words))

    @staticmethod
    def _dns_lines(L: str, d: dict | None) -> list[str]:
        """Строки «DNS на сервере» для экрана состояния: выключен, работает (со счётчиками) или ошибка."""
        if not d:
            return [tr(L, "st_dns_off")]
        if d.get("state") != "on":
            return [tr(L, "st_dns_err")]
        mode = ", ".join({"doh": "DoH", "dot": "DoT"}.get(m) or tr(L, "st_dns_plain") for m in d.get("modes") or [d.get("encrypt") or "plain"])
        # адреса — те, что стоят в конфигах клиентов, а не где слушает программа: в режиме контейнера это связь маршрутизатора
        names = ", ".join(d.get("names") or [])
        out = [tr(L, "st_dns_on", addr=names, mode=mode) if names else tr(L, "st_dns_run", mode=mode)]
        if d.get("queries") is not None:
            out.append(tr(L, "st_dns_stats", q=d["queries"], c=d.get("cached") or 0))
        if d.get("upstream_error"):
            out.append(tr(L, "st_dns_upfail"))
        return out

    def _exit_line(self, c: dict, u: dict, st: dict) -> str:
        L = c["lang"]
        h = self.ops.health(u["id"])
        if not u.get("enabled", True):
            return tr(L, "ex_off", name=u["name"])
        eff = self.ops.resolve("up:" + u["id"], st)
        to = self.out_label(c, eff, st)
        if h.get("healthy"):
            if self.ops.over_quota(u):
                return tr(L, "ex_quota", name=u["name"], to=to)
            return tr(L, "ex_up", name=u["name"])
        return tr(L, "ex_down", name=u["name"], to=to)

    @staticmethod
    def _online(x: dict, now: float) -> bool:
        hs = (x.get("live") or {}).get("handshake") or 0
        return bool(x.get("enabled")) and hs > 0 and now - hs < ONLINE

    def _here(self, x: dict, now: float) -> bool:
        """Клиент в сети — хоть одним своим устройством."""
        return any(self._online(d, now) for d in x["devs"])

    def _icon(self, x: dict, now: float) -> str:
        """Клиент (groups.people) или одно его устройство."""
        if not x.get("enabled"):
            return "⏸"
        return "🟢" if (self._here(x, now) if "devs" in x else self._online(x, now)) else "⚪"

    def show_clients(self, c: dict, at: str, msg: dict | None) -> None:
        """Все клиенты одним списком (владелец 2026-12-10, вариант Б): сначала AWG, потом WG, потом SOCKS, внутри — по имени; у клиента из
        нескольких устройств пометка — протоколы всех, а место — по первому. at — «страница» или «протокол:страница»: фильтр. Клиенты одного
        протокола — ни пометок, ни фильтров, вместо пометки — трафик, как до 1.27.0."""
        L = c["lang"]
        people = groups.people(self.ops.snapshot(), self.ops.clients())
        if not people:
            self._show(c, tr(L, "cl_empty"), kb([(tr(L, "b_add"), "add")], self._back(c)), msg)
            return
        order = list(protos.PROTOS)
        people.sort(key=lambda x: (order.index(x["ps"][0]), x["name"].casefold()))
        count = {p: n for p in order if (n := sum(1 for x in people if p in x["ps"]))}
        many = len(count) > 1
        only, _, page = at.rpartition(":")
        only = only if many and only in count else ""       # последнего клиента этого протокола удалили — снова все
        shown = [x for x in people if not only or only in x["ps"]]
        pages = math.ceil(len(shown) / PAGE)
        page = min(int(page) if page.isdecimal() else 0, pages - 1)
        to = lambda n, p=only: f"cl:{p}:{n}" if p else f"cl:{n}"
        self._at = to(page)[3:]
        now = time.time()
        rows = [[(tr(L, "b_add"), "add")]]           # «Новый клиент» — первой кнопкой над списком
        if many:
            rows.append([(f"{'✓ ' if p == only else ''}{TAGS[p] if p else tr(L, 'cl_all')} · {n}", to(0, p))
                         for p, n in [("", len(people)), *count.items()]])
        for x in shown[page * PAGE:(page + 1) * PAGE]:
            what = "" if only else ", ".join(TAGS[p] for p in x["ps"]) if many else fmt_size(self.ops.traffic_month(x["id"]), L)
            rows.append([(f"{self._icon(x, now)} {x['name']}" + (f" · {what}" if what else ""), "c:" + x["id"])])
        if pages > 1:
            nav = []
            if page > 0:
                nav.append(("‹", to(page - 1)))
            nav.append((f"{page + 1}/{pages}", to(page)))
            if page < pages - 1:
                nav.append(("›", to(page + 1)))
            rows.append(nav)
        rows.append(self._back(c))
        n = len(people)
        if only:            # в fa имя протокола латиницей — отдельным куском, иначе число после него встаёт не на своё место
            n = ("\u2068{}\u2069" if L == "fa" else "{}").format(protos.TITLE[only]) + " · " + tr(L, "pc_of", n=len(shown), total=n)
        self._show(c, tr(L, "cl_title", n=n), kb(*rows), msg)

    def _client(self, who: str, st: dict | None = None, people: list[dict] | None = None) -> dict:
        """Клиент (groups.people) по номеру или ключу любого его устройства: кнопки уведомлений и прежних сообщений знают ключ. Номера больше
        нет и у того, у кого осталось одно устройство, — «кнопка устарела», а не «клиента нет»."""
        st = st or self.ops.snapshot()
        cid = groups.of(st, who)
        x = next((x for x in people or groups.people(st, self.ops.clients()) if x["id"] == cid), None)
        if not x:
            raise BotError("stale" if groups.is_cid(who) else "gone")
        return x

    def _client_now(self, who: str) -> dict:
        """То же перед действием — но только он сам: ключ из прежнего сообщения мог стать устройством другого клиента («Из клиентов»), и
        «Выключить» или «Удалить» под ним — не о том, кому он достался."""
        x = self._client(who)
        if x["id"] != who:
            raise BotError("stale")
        return x

    def _dev_line(self, L: str, d: dict, many: bool, now: float) -> str:
        """Устройство строкой на карточке: «🟢 Телефон · AWG · 10.8.1.2». Адреса у пользователя прокси человеку незачем."""
        p = d.get("proto") or "awg"
        return html.escape(" · ".join(filter(None, (f"{self._icon(d, now)} {d['device']}", many and TAGS[p], p != "socks" and d.get("ip")))),
                           quote=False)

    def show_client(self, c: dict, who: str, msg: dict | None, note: str = "") -> None:
        """Карточка клиента. msg=None — новым сообщением внизу (после файлов), note — строка снизу."""
        L = c["lang"]
        st = self.ops.snapshot()
        people = groups.people(st, self.ops.clients())
        x = self._client(who, st, people)
        who, devs = x["id"], x["devs"]
        many = len({p for y in people for p in y["ps"]}) > 1        # пометки протоколов — как в списке
        lim = (st.get("limits") or {}).get(who) or {}
        now = time.time()
        off = [p for p in x["ps"] if not protos.is_on(st, p)]
        lines = [f"<b>{html.escape(x['name'])}</b>"]
        if not x["enabled"]:
            ao = lim.get("auto_off") or ""
            lines.append(tr(L, "cd_off_exp" if ao == "exp" else "cd_off_quota" if ao.startswith("quota:")
                            else "cd_off"))
        elif self._here(x, now):
            lines += [] if x["group"] else [tr(L, "cd_online")]         # у нескольких устройств это видно по точкам строк
        elif off != x["ps"]:            # серверы всех его устройств выключены — «не подключался» было бы неправдой: ниже сказано, почему
            hs = max((d.get("live") or {}).get("handshake") or 0 for d in devs)
            lines.append(tr(L, "cd_seen", ago=fmt_ago(now - hs, L)) if hs else tr(L, "cd_never"))
        lines += [tr(L, "cd_srv_off", proto=protos.TITLE[p]) for p in off]
        calls = st.get("dial") or {}
        for d in devs:
            p = d.get("proto") or "awg"
            if x["group"]:
                lines.append(self._dev_line(L, d, many, now))
            elif p != "socks":
                lines.append(tr(L, "cd_ip_p" if many else "cd_ip", proto=protos.TITLE[p], ip=d.get("ip") or "—"))
            elif many:
                lines.append(protos.TITLE[p])
            if calls.get(d["public_key"]):          # сторона B: сервер звонит ему сам (PR #71)
                lines.append(tr(L, "cd_dial", to=calls[d["public_key"]]))
        tv = self.ops.traffic_view(who)
        lines.append(tr(L, "cd_traffic", month=fmt_size(tv.get("month_rx", 0) + tv.get("month_tx", 0), L),
                        total=fmt_size(tv.get("total_rx", 0) + tv.get("total_tx", 0), L)))
        if lim.get("expires"):
            lines.append(tr(L, "cd_until", date=fmt_date(lim["expires"])))
        if lim.get("quota"):
            period = lim.get("period") or "month"
            lines.append(tr(L, "cd_quota_" + period, used=fmt_size(self.ops.used(who, period), L),
                            quota=fmt_size(lim["quota"], L)))
        lines.append(tr(L, "cd_exit_bal" if self._balanced(x) else
                        "cd_exit_own" if self._own_out(st, who) != "inherit" else "cd_exit", out=self._out_now(c, x, st)))
        gives = any(d.get("has_config") for d in devs)
        if not gives:
            lines.append("")
            lines.append(tr(L, "cd_app"))
        # ряды — решение владельца 2026-12-10: подключение, выход, продление (только если есть срок или лимит), выключить и удалить
        row1 = [(tr(L, "b_conn" if x["ps"] == ["socks"] else "b_config"), "cfg:" + who)] if gives else []
        row1.append((tr(L, "b_share"), "sh:" + who))
        more = []
        if lim.get("expires"):
            more.append((tr(L, "b_days"), "d30:" + who))
        if lim.get("quota"):
            more.append((tr(L, "b_gb"), "g10:" + who))
        row4 = [(tr(L, "b_off"), "off:" + who) if x["enabled"] else (tr(L, "b_on"), "on:" + who), (tr(L, "b_delete"), "dl:" + who)]
        if note:
            lines += ["", note]
        self._show(c, "\n".join(lines), kb(row1, [(tr(L, "b_out"), "co:" + who)], more, row4,
                                           [(tr(L, "b_list"), "cl:" + self._at)] + self._back(c)), msg)

    def show_devices(self, c: dict, x: dict, msg: dict | None) -> None:
        """«📱 Конфиг» клиента из нескольких устройств → «Какое устройство?» (владелец 2026-12-23). Добавлять, удалять и отделять — в панели."""
        L = c["lang"]
        now = time.time()
        rows = [[(f"{self._icon(d, now)} {d['device']}" + (f" · {TAGS[d.get('proto') or 'awg']}" if len(x["ps"]) > 1 else ""),
                  "cfg:" + d["public_key"])] for d in x["devs"]]
        self._show(c, tr(L, "dev_ask"), kb(*rows, [("‹ " + x["name"], "c:" + x["id"])]), msg)

    def _balanced(self, x: dict) -> bool:
        return any(self.ops.balanced(d["public_key"]) for d in x["devs"])

    def _out_now(self, c: dict, x: dict, st: dict) -> str:
        """Выход клиента сейчас. Он один на все устройства; разный — у «По умолчанию» разных протоколов: тогда все, как в панели."""
        return ", ".join(dict.fromkeys(self._out_dot(c, self.ops.client_out(d["public_key"]), st) for d in x["devs"]))

    @staticmethod
    def _own_out(st: dict, who: str) -> str:
        """Что выбрано у клиента: выход, inherit — «как у всех», balance — своя балансировка (#93; выбирают её в панели)."""
        cp = (st.get("clients") or {}).get(who) or {}
        return "balance" if clbal.ids(cp) else cp.get("outbound") or "inherit"

    def show_client_out(self, c: dict, pk: str, msg: dict | None) -> None:
        """«Сменить выход» клиента (PR #77; решение владельца 2026-12-10): «как у всех», напрямую и выходы — с номерами, пометками и
        точками картинки «Выходы». Подтверждения нет: один человек, отменяется одним нажатием. «Блокировать», «Напрямую — с адреса» и
        свою балансировку выбирают в панели: бот их не предлагает, а выбранные показывает текущим выбором — кнопкой, которая ничего не меняет."""
        L = c["lang"]
        st = self.ops.snapshot()
        x = self._client(pk, st)             # клиента удалили, пока экран открыт — «такого клиента нет»
        pk = x["id"]
        cur = self._own_out(st, pk)
        now = self._out_now(c, x, st)
        if self._balanced(x):
            now = tr(L, "co_now_bal", False, out=now)
        # «как у всех клиентов WireGuard» — пока протокол у клиента один
        many = len(self.ops.protos_on(st)) > 1 and len(x["ps"]) == 1
        lines = [tr(L, "co_title", name=x["name"]),
                 tr(L, "co_now_own", out=now) if cur != "inherit" else
                 tr(L, "co_now_p", proto=protos.TITLE[x["ps"][0]], out=now) if many else tr(L, "co_now", out=now)]
        cp = (st.get("clients") or {}).get(pk) or {}
        if cp.get("rules_mode") == "custom" and cp.get("rules"):
            lines.append(tr(L, "co_rules", n=len(cp["rules"])))
        # ⭐ — по записи клиента: под балансировкой фактический выход выбирает она, а выбор человека — «Как у всех»
        star = lambda out: " ⭐" if cur == out else ""
        every = ", ".join(dict.fromkeys(tr(L, "o_bal", False) if (protos.route(st, p).get("balance") or {}).get("on") else
                                        self._out_dot(c, protos.route(st, p)["default"], st) for p in x["ps"]))
        rows = [[(f"{tr(L, 'o_inherit', False)} · {every}{star('inherit')}", "cs:inherit:" + pk)]]
        if cur in ("block", "balance") or cur.startswith("direct@"):
            rows.append([((tr(L, {"block": "o_block_at", "balance": "o_bal"}[cur], False) if cur in ("block", "balance") else
                           "🏠 " + self.out_label(c, cur, st)) + " ⭐", "co:" + pk)])
        rows.append([("🏠 " + tr(L, "ex_direct", False) + star("direct"), "cs:direct:" + pk)])
        rows += [[(f"{i}. {DOTS[self._exit_state(u)]} {self._exit_tagged(u)}{star('up:' + u['id'])}",
                   f"cs:up:{oid(u['id'])}:{pk}")] for i, u in enumerate(self._exits(st), 1)]
        rows.append([("‹ " + x["name"], "c:" + pk)])
        self._show(c, "\n".join(lines), kb(*rows), msg)

    def _exits(self, st: dict) -> list[dict]:
        """Выходы по порядку бота: все AWG, потом WG, потом SOCKS, внутри — как на вкладке «Выходы»; конфиг не разбирается — в конце.
        Номера на картинке и на кнопках — по этому списку."""
        order = list(TAGS)
        rank = lambda u: order.index(k) if (k := self.ops.exit_kind(u)) in TAGS else len(order)
        return sorted(st.get("upstreams") or [], key=rank)

    def _exit_tagged(self, u: dict) -> str:
        """«Finland · WG»: имя и чем сервер подключается к выходу (пометка латиницей на всех языках)."""
        tag = TAGS.get(self.ops.exit_kind(u))
        return f"{u['name']} · {tag}" if tag else u["name"]

    def _out_dot(self, c: dict, out, st: dict) -> str:
        """Выход для строки «Сейчас: …»: у выхода — цветная точка и имя, остальное — словами (out_label)."""
        u = next((u for u in st.get("upstreams") or [] if out == "up:" + u["id"]), None)
        return f"{DOTS[self._exit_state(u)]} {u['name']}" if u else self.out_label(c, out, st)

    def _exit_icon(self, u: dict) -> str:
        if not u.get("enabled", True):
            return "⚪"
        if not self.ops.health(u["id"]).get("healthy"):
            return "🔴"
        return "📦" if self.ops.over_quota(u) else "🟢"

    def _defaults(self, st: dict) -> tuple[dict[str, str], list[str]]:
        """«По умолчанию» включённых протоколов: ({протокол: выход}, [у кого балансировка]) — при балансировке выхода «по умолчанию» нет."""
        ps = self.ops.protos_on(st)
        bal = [p for p in ps if (protos.route(st, p).get("balance") or {}).get("on")]
        return {p: protos.route(st, p)["default"] for p in ps if p not in bal}, bal

    def _defaults_lines(self, c: dict, st: dict, one: str) -> list[str]:
        """Что «по умолчанию» сейчас: одной строкой (one — ключ текста), когда протокол один, иначе — по строке на протокол."""
        L = c["lang"]
        ps = self.ops.protos_on(st)
        d, _ = self._defaults(st)
        what = lambda p: self._out_dot(c, d[p], st) if p in d else tr(L, "o_bal", False)
        return [tr(L, one, out=what(ps[0]))] if len(ps) < 2 else [tr(L, "mk_now_p", proto=protos.TITLE[p], out=what(p)) for p in ps]

    def show_exits(self, c: dict, msg: dict | None, note: str = "") -> None:
        """Все выходы одним списком (владелец 2026-12-05): номер, пометка AWG, WG или SOCKS, ⭐ у «По умолчанию» хотя бы одного
        протокола. Выход открывает свой экран; балансировку, выключенную отсюда или в панели, можно вернуть."""
        L = c["lang"]
        st = self.ops.snapshot()
        ups = self._exits(st)
        ps = self.ops.protos_on(st)
        d, bal = self._defaults(st)
        star = lambda out: " ⭐" if out in d.values() else ""
        back = [[(tr(L, "b_bal_back", False) if len(ps) < 2 else tr(L, "b_bal_back_p", False, proto=protos.TITLE[p]), "bb:" + p)]
                for p in ps if self.ops.can_balance_back(st, p)]
        end = [*back, [(tr(L, "b_refresh"), "ex")] + self._back_server(c)]
        direct = [("🏠 " + tr(L, "ex_direct", False) + star("direct"), "eo:direct")]
        # картинкой (ВЛ2, 1.26.0): строки с номерами, кнопки — с теми же номерами; не вышло — экран текстом, как раньше
        png = self._card(L, "exits", {
            "balance": bool(bal), "balance_for": [protos.TITLE[p] for p in bal] if 0 < len(bal) < len(ps) else [],
            "rows": [(None, None, None, bool(star("direct")))] + [
                (i, self._exit_state(u), tgcard.exit_name(u["name"]), bool(star("up:" + u["id"])),
                 TAGS.get(self.ops.exit_kind(u)), self._called(u)) for i, u in enumerate(ups, 1)]})
        if png is not None:
            rows = [direct] + [[(f"{i}. {self._exit_tagged(u)}{star('up:' + u['id'])}", "eo:" + u["id"])] for i, u in enumerate(ups, 1)]
            self._show_card(c, "exits", png, note, kb(*rows, *end), msg)     # подписи нет — только итог действия
            return
        lines = [tr(L, "ex_title")]
        lines += [tr(L, "st_balance")] if bal and len(ps) < 2 else self._defaults_lines(c, st, "st_default")
        if note:
            lines += ["", note]
        rows = [direct] + [[(f"{i}. {DOTS[self._exit_state(u)]} {self._exit_tagged(u)}{star('up:' + u['id'])}", "eo:" + u["id"])]
                           for i, u in enumerate(ups, 1)]
        self._show(c, "\n".join(lines), kb(*rows, *end), msg)

    def _called(self, u: dict):
        """Обратный выход (PR #71): сколько секунд назад звонил его сервер; ещё не звонил — True; обычный выход — None."""
        if not self.ops.exit_reverse(u):
            return None
        age = self.ops.health(u["id"]).get("handshake_age") if u.get("enabled", True) else None
        return True if age is None else max(0, float(age))

    def _exit_state(self, u: dict) -> str:
        """Слово состояния на картинке «Выходы»: выключен, подключается, лимит исчерпан, работает, не отвечает."""
        if not u.get("enabled", True):
            return "off"
        h = self.ops.health(u["id"])
        if h.get("state") == "connecting":
            return "wait"
        if not h.get("healthy"):
            return "down"
        return "quota" if self.ops.over_quota(u) else "up"

    def _exit_of(self, st: dict, uid: str) -> tuple[str, str]:
        """'direct' или id выхода → (значение выхода, имя); нет такого — «Такого выхода больше нет»."""
        return ("direct", "") if uid == "direct" else ("up:" + uid, self._exit_name(uid, st=st))

    def show_exit(self, c: dict, uid: str, msg: dict | None, note: str = "") -> None:
        """Экран одного выхода ('direct' или id): состояние, у кого он «По умолчанию», трафик за месяц, проверка и «Сделать по
        умолчанию» (есть у кого — иначе кнопки нет)."""
        L = c["lang"]
        st = self.ops.snapshot()
        out, name = self._exit_of(st, uid)
        if uid == "direct":
            lines = [f"<b>🏠 {html.escape(tr(L, 'ex_direct', False))}</b>", tr(L, "eo_direct")]
        else:
            u = next(u for u in st["upstreams"] if u["id"] == uid)
            lines = [f"<b>🌐 {html.escape(self._exit_tagged(u))}</b>", self._exit_line(c, u, st)]
            if (called := self._called(u)) is not None:
                k, n = ("", 0) if called is True else tgcard.ago_parts(called)
                lines.append(tr(L, "eo_called", ago=tr(L, k, n=n)) if k else tr(L, "eo_rev"))
        d, _ = self._defaults(st)
        ps = self.ops.protos_on(st)
        mine = [p for p in ps if d.get(p) == out]
        if mine:
            lines.append(tr(L, "eo_default") if len(ps) < 2 else tr(L, "eo_default_p", protos=", ".join(protos.TITLE[p] for p in mine)))
        if self.ops.acct_ok():
            tv = self.ops.out_view(uid)
            lines.append(tr(L, "eo_month", size=fmt_size(tv.get("month_rx", 0) + tv.get("month_tx", 0), L)))
        if note:
            lines += ["", note]
        make = [(tr(L, "b_make_default"), "mk:" + uid)] if len(mine) < len(ps) else []
        self._show(c, "\n".join(lines), kb([(tr(L, "b_probe_one"), "pr:" + uid)], make,
                                           [(tr(L, "b_back_exits"), "ex")] + self._back(c)), msg)

    def show_make_default(self, c: dict, uid: str, msg: dict | None) -> None:
        """«Для каких клиентов?» — что «по умолчанию» сейчас у каждого включённого протокола и кнопки тех, у кого этот выход ещё не
        по умолчанию. Меняется путь многих людей сразу: этот экран и есть подтверждение, первое нажатие ничего не меняет."""
        L = c["lang"]
        st = self.ops.snapshot()
        out, name = self._exit_of(st, uid)
        ps = self.ops.protos_on(st)
        d, bal = self._defaults(st)
        many = len(ps) > 1
        lines = [tr(L, "mk_title", name=name or tr(L, "ex_direct", False)), *([tr(L, "mk_who"), ""] if many else []),
                 *self._defaults_lines(c, st, "mk_now")]
        if bal:
            lines += ["", tr(L, "mk_bal_p", protos=", ".join(protos.TITLE[p] for p in bal)) if many else tr(L, "mk_bal")]
        if many:
            rows = [[(protos.TITLE[p], f"mg:{p}:{uid}") for p in ps if d.get(p) != out], [(tr(L, "b_mk_all"), "mg:all:" + uid)],
                    [(tr(L, "b_cancel"), "eo:" + uid)]]
        else:
            rows = [[(tr(L, "b_mk_go"), f"mg:{ps[0]}:{uid}"), (tr(L, "b_cancel"), "eo:" + uid)]]
        self._show(c, "\n".join(lines), kb(*rows), msg)

    # ------------------------------------------------------------- действия
    def do_days(self, c: dict, pk: str) -> str:
        x = self._client_now(pk)
        L = (self.ops.snapshot().get("limits") or {}).get(pk) or {}
        if not L.get("expires"):        # срок уже сняли, а кнопка осталась под прежним сообщением: прибавлять не к чему (Ю3.10)
            raise BotError("stale")
        exp = int(max(time.time(), L.get("expires") or 0) + 30 * DAY)
        self.ops.apply_limits(pk, exp, L.get("quota"), L.get("period") or "month")
        self.ops.audit(Msg("tg.act_days", name=x["name"], date=fmt_date(exp)))
        return tr(c["lang"], "ok_days", False, name=x["name"], date=fmt_date(exp))

    def do_gb(self, c: dict, pk: str) -> str:
        x = self._client_now(pk)
        L = (self.ops.snapshot().get("limits") or {}).get(pk) or {}
        if not L.get("quota"):
            raise BotError("stale")
        quota = int((L.get("quota") or 0) + 10 * GB)
        self.ops.apply_limits(pk, L.get("expires"), quota, L.get("period") or "month")
        gb = f"{quota / GB:.2f}".rstrip("0").rstrip(".")        # не «1e+03» при лимите от 1000 ГБ
        self.ops.audit(Msg("tg.act_gb", name=x["name"], gb=gb))
        return tr(c["lang"], "ok_gb", False, name=x["name"], gb=gb)

    def new_client(self, c: dict, msg: dict | None, name: str = "") -> None:
        """«➕ Новый клиент» и /add (с именем и без): включено больше одного протокола — сначала «какой протокол?» (владелец 2026-12-10), включён
        один — сразу имя. Строка о протоколе — только у AmneziaWG, как и в окне панели: про остальные догадаются сами."""
        L = c["lang"]
        ps = self.ops.protos_on(self.ops.snapshot())
        self._name_new = (name, time.time()) if name else None
        if len(ps) < 2:
            self._name_or_add(c, ps[0])
            return
        lines = [tr(L, "np_ask", name=name or tr(L, "cmd_add", False))] + (["", tr(L, "np_awg")] if "awg" in ps else [])
        self._show(c, "\n".join(lines), kb([(protos.TITLE[p], "np:" + p) for p in ps], [(tr(L, "b_cancel"), "nx")]), msg)

    def _name_or_add(self, c: dict, proto: str) -> None:
        """Протокол известен: имя уже дали («/add Имя») — создать, нет — спросить."""
        got, self._name_new = self._name_new, None
        if got and time.time() - got[1] < ASK_TTL:
            self.do_add(c, got[0], proto)
        else:
            self.ask(c, "add", proto=proto)

    def _ask_off(self, c: dict) -> None:
        """Вопрос про имя больше не ждёт ответа: передумали или выбрали другой протокол."""
        self._name_new = None
        ask, self._ask = self._ask, None
        if ask and ask.get("msg"):
            self._delete(c, ask["msg"])

    def do_add(self, c: dict, name: str, proto: str = "awg") -> None:
        pk = self.ops.add_client(name.strip()[:60], proto)
        x = self._client_wait(pk)
        ok = tr(c["lang"], "add_ok", name=x.get("name") or name if x else name)
        self.send_config(c, pk)
        if x:                         # карточка нового клиента — меню под файлами
            self.show_client(c, pk, None, ok)
        else:
            self.show_menu(c, None, ok, move=True)

    def _client_wait(self, pk: str) -> dict | None:
        """Новый клиент появляется в списке движка после следующего опроса сервера."""
        for _ in range(20):
            x = next((x for x in self.ops.clients() if x["public_key"] == pk), None)
            if x:
                return x
            self.ops.refresh_clients()
            time.sleep(0.5)
        return None

    def send_config(self, c: dict, pk: str, dev: str = "") -> str:
        """Конфиг устройства pk (у SOCKS5 — ссылка, логин и пароль) в чат; dev — его название, когда их у клиента несколько. → ключ строки
        «отправлено»."""
        L = c["lang"]
        try:
            cfg = self.ops.client_config(pk)
        except Exception as e:  # noqa: BLE001
            key = getattr(getattr(e, "detail", None) or getattr(e, "msg", None), "key", "")
            if key == "usr.no_key":
                raise BotError("cd_app") from None
            if key == "err.not_found":
                raise BotError("gone") from None
            raise
        name = cfg.get("name") or pk[:8]
        if cfg.get("proto") == "socks":
            send_socks(c["token"], c["chat_id"], L, cfg, c["via"], dev)
            self.ops.audit(Msg("tg.act_config", name=name))
            return "sx_done"
        # без имени клиента (ВЛ3, 1.26.0): QR — с той же подписью, что получает сам клиент, файл — без подписи (имя
        # файла и так 8 цифр, users.conf_label); строка «QR не поместился» — когда она нужна
        caption = ""
        try:
            notify.send_photo(c["token"], c["chat_id"], qr.png(cfg["conf"]), whose(dev) + cfg_caption(L, cfg), c["via"],
                              html=True)
        except qr.QRTooBig:
            caption = whose(dev) + tr(L, "cfg_qr_big")
        notify.send_document(c["token"], c["chat_id"], cfg.get("filename") or "awg.conf",
                             cfg["conf"].encode(), caption, c["via"], html=True)
        if cfg.get("link"):
            self._send(c, vpn_key(L, cfg["link"]))
        self.ops.audit(Msg("tg.act_config", name=name))
        return "cfg_done"

    def do_share(self, c: dict, pk: str) -> str:
        """Личная ссылка — строкой в карточке клиента."""
        x = self._client(pk)
        url = self.ops.share(pk)
        self.ops.audit(Msg("tg.act_share", name=x["name"]))
        text = tr(c["lang"], "share", name=x["name"], url=url)
        invite = self.ops.invite(pk)
        return text + "\n\n" + tr(c["lang"], "share_bot", url=invite) if invite else text

    def ask_delete(self, c: dict, pk: str, msg: dict | None) -> None:
        """Удаление — только после подтверждения; «Отмена» возвращает карточку клиента."""
        L = c["lang"]
        x = self._client_now(pk)
        self._show(c, tr(L, "del_ask_all" if x["group"] else "del_ask", name=x["name"]),
                   kb([(tr(L, "b_delete_go"), "dlgo:" + pk), (tr(L, "b_cancel"), "c:" + pk)]), msg)

    def do_delete(self, c: dict, pk: str) -> str:
        x = self._client_now(pk)
        keys = {d["public_key"] for d in x["devs"]}
        self.ops.delete_client(pk)
        self.ops.audit(Msg("tg.act_delete", name=x["name"]))
        for _ in range(20):           # список клиентов движка обновится после следующего опроса сервера
            if not any(y["public_key"] in keys for y in self.ops.clients()):
                break
            self.ops.refresh_clients()
            time.sleep(0.5)
        return tr(c["lang"], "ok_deleted", False, name=x["name"])

    def _exit_name(self, uid: str, lang: str = "en", st: dict | None = None) -> str:
        if uid == "direct":
            return tr(lang, "ex_direct", False)
        u = next((u for u in (st or self.ops.snapshot()).get("upstreams", []) if u["id"] == uid), None)
        if not u:
            raise BotError("gone_exit")
        return u["name"]

    def do_probe(self, c: dict, uid: str) -> str:
        """Проверка выхода → строка для экрана «Выходы»."""
        L = c["lang"]
        name = self._exit_name(uid, L)
        r = self.ops.probe("direct" if uid == "direct" else "up:" + uid)
        if r.get("ok"):
            cc = r.get("cc") or ""
            text = tr(L, "pr_ok", name=name, ip=r.get("ip") or "?", cc=f"({cc})" if cc else "",
                      ms=r.get("latency_ms") if r.get("latency_ms") is not None else "?")
            if r.get("udp") is not None:
                text += tr(L, "pr_udp" if r["udp"] else "pr_no_udp", False)
        else:
            err = r.get("error")
            text = tr(L, "pr_fail", name=name, error=self._err(err, L) if isinstance(err, Msg) else (err or "?"))
        return text.replace("  ", " ")

    def _done(self, c: dict, done: str, changed: bool) -> str:
        """Итог действия всплывающей подсказкой; у кого-то сменился путь — сказать об обрыве, как панель (toast.reconnect)."""
        return tr(c["lang"], "drops", False, done=done) if changed else done

    def _who(self, st: dict, ps: list[str]) -> str:
        """Имена протоколов для журнала панели; протокол в работе один — пусто: слов о нём нет."""
        return ", ".join(protos.TITLE[p] for p in ps) if len(self.ops.protos_on(st)) > 1 else ""

    def do_default(self, c: dict, uid: str, who: str) -> str:
        """«По умолчанию» — этот выход у клиентов протокола who (или all — у всех включённых)."""
        st = self.ops.snapshot()
        out, name = self._exit_of(st, uid)
        ps = self.ops.protos_on(st)
        if who != "all" and who not in ps:          # протокол успели выключить — или данные кнопки не наши
            raise BotError("stale")
        ps = ps if who == "all" else [who]
        changed = self.ops.set_default(out, ps)
        # в журнал панели — сообщением: его переводит браузер на язык панели, а не бота
        key, names = "tg.act_default" if name else "tg.act_default_direct", self._who(st, ps)
        self.ops.audit(Msg(key + "_p", protos=names, **({"name": name} if name else {})) if names else
                       Msg(key, **({"name": name} if name else {})))
        label = self._out_dot(c, out, st)
        done = tr(c["lang"], "mk_ok", False, out=label) if not names else "⭐ " + tr(c["lang"], "mk_now_p", False, proto=names, out=label)
        return self._done(c, done, changed)

    def do_balance_back(self, c: dict, p: str) -> str:
        """«Вернуть балансировку»: те же выходы и то же «Если все выходы недоступны», что были, когда её выключили."""
        st = self.ops.snapshot()
        if p not in self.ops.protos_on(st) or not self.ops.can_balance_back(st, p):
            raise BotError("stale")                 # её уже включили, выходов не осталось — или данные кнопки не наши
        changed = self.ops.balance_back(p)
        names = self._who(st, [p])
        self.ops.audit(Msg("tg.act_bal_back_p", protos=names) if names else Msg("tg.act_bal_back"))
        return self._done(c, tr(c["lang"], "bal_ok", False), changed)

    def do_client_out(self, c: dict, pk: str, out: str) -> str:
        """Выход одного клиента — запись та же, что у окна клиента. «Блокировать» и «Напрямую — с адреса» из бота не выбирают: такое
        значение в кнопке — не наше."""
        L = c["lang"]
        x = self._client_now(pk)
        st = self.ops.snapshot()
        u = next((u for u in st.get("upstreams") or [] if out == "up:" + oid(u["id"])), None)
        if u is None and out not in ("inherit", "direct"):
            raise BotError("gone_exit" if out.startswith("up:") else "stale")
        to = "up:" + u["id"] if u else out
        changed = self.ops.set_client_out(pk, to)
        self.ops.audit(Msg("tg.act_client_out", name=x["name"], out=u["name"]) if u
                       else Msg("tg.act_client_out_" + out, name=x["name"]))      # inherit | direct
        label = tr(L, "o_inherit", False) if out == "inherit" else self._out_dot(c, to, st)
        return self._done(c, tr(L, "co_ok", False, name=x["name"], out=label), changed)

    def do_route(self, c: dict, text: str) -> None:
        L = c["lang"]
        target = text.strip().split()[0][:253] if text.strip() else ""
        try:
            r = self.ops.trace(target)
        except Exception as e:  # noqa: BLE001
            key = getattr(getattr(e, "detail", None), "key", "")
            if key in ("tr.ipv6", "tr.ipv6_only"):
                raise BotError("rt_v6") from None
            if key == "err.ip_or_domain":
                raise BotError("rt_bad") from None
            raise
        st = self.ops.snapshot()
        ip = r.get("ip") or target
        out = self.out_label(c, r.get("result"), st)
        lines = [tr(L, "rt_res_ip", ip=ip, out=out) if ip == target
                 else tr(L, "rt_res", target=target, ip=ip, out=out)]
        steps = r.get("steps") or []
        match = next((s for s in steps if isinstance(s, Msg) and s.key == "tr.match"), None)
        cloud = next((s for s in steps if isinstance(s, Msg) and s.key == "tr.cloud_meta"), None)
        if cloud:                              # служебный адрес облака: закрыт всегда, не «по умолчанию» (П50)
            lines.append(uitext.text(L, cloud))
        elif any(isinstance(s, Msg) and s.key == "tr.local" for s in steps):
            lines = [tr(L, "rt_res_ip", ip=ip, out=tr(L, "o_direct")), tr(L, "rt_local")]
        elif match:
            lines.append(tr(L, "rt_rule", list=self.ops.list_name(match.p.get("list")),
                            net=match.p.get("net")))
        else:
            lines.append(tr(L, "rt_default"))
        eff, res = r.get("effective"), r.get("result")
        if res and res.startswith("up:") and _tunnel_num(st, res) != eff:
            lines.append(tr(L, "rt_now", out=self.out_label(c, eff, st)))
        self._send(c, "\n".join(lines))

    def do_backup(self, c: dict) -> None:
        try:
            self.ops.backup(c)
        except Exception as e:  # noqa: BLE001
            raise BotError("bk_fail", error=self._err(e, c["lang"])) from None
        self.ops.audit(Msg("tg.act_backup"))
        self.show_menu(c, None, tr(c["lang"], "bk_done"), move=True)    # меню — под файлом

    def ask_update(self, c: dict, msg: dict | None = None) -> None:
        L = c["lang"]
        v = self.ops.update_info()
        if not v.get("available") or not v.get("latest"):
            self._show(c, tr(L, "up_none", version=v.get("current") or self.ops.version), kb(self._back(c)), msg)
            return
        self._show(c, tr(L, "up_ask", version=v["latest"]),
                   kb([(tr(L, "b_update_go"), "upgo"), (tr(L, "b_cancel"), "m")]), msg)

    def do_update(self, c: dict, msg: dict | None = None) -> None:
        L = c["lang"]
        v = self.ops.update_info()
        if not v.get("available") or not v.get("latest"):
            self._show(c, tr(L, "up_none", version=v.get("current") or self.ops.version), kb(self._back(c)), msg)
            return
        self.ops.start_update(v["latest"])
        self._st["update"] = {"to": v["latest"], "t": time.time()}
        self._save()
        self.ops.audit(Msg("tg.act_update", version=v["latest"]))
        self._show(c, tr(L, "up_started", version=v["latest"]), kb(self._back(c)), msg)


def _plain(text: str) -> str:
    """Текст без разметки HTML — так Telegram считает длину подписи."""
    return html.unescape(re.sub(r"<[^>]+>", "", text))


def _tunnel_num(st: dict, out: str):
    """'up:<id>' → номер туннеля выхода (так выход выглядит после resolve, когда он работает)."""
    u = next((u for u in st.get("upstreams", []) if "up:" + u["id"] == out), None)
    return u.get("num") if u else None

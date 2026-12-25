"""Правила проекта, которые легко забыть: python3 -m unittest discover tests

Каждый тест здесь — правило, проверяемое автоматически: его нельзя пропустить при чтении.
"""
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from app import dnsaddr, lists, protos, srcaddr, traffic  # noqa: E402
from app.store import Store  # noqa: E402
from app import panel  # noqa: E402
from app.api import backup, clients, exits, routing  # noqa: E402
from tests.seed import legacy, legacy_lists  # noqa: E402,F401
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/panel_js.py
import panel_js  # noqa: E402

LANGS = ("ru", "en", "zh", "fa")
STR = r'"((?:[^"\\]|\\.)*)"'


def read(*path) -> str:
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


def i18n() -> dict[str, dict[str, str | None]]:
    """Словари app/static/i18n.js: язык → {ключ: строка (None — формы множественного числа)}."""
    js = read("app", "static", "i18n.js")
    out = {lang: {} for lang in LANGS}
    main_obj = js[js.index("const I18N = {"):]
    main_obj = main_obj[:main_obj.index("\n};")]
    parts = re.split(r"\n  (ru|en|zh|fa): \{", main_obj)     # основной объект: «  ru: { … },»
    blocks = list(zip(parts[1::2], parts[2::2]))
    for m in re.finditer(r"Object\.assign\(I18N\.(\w+), \{(.*?)\n\}\);", js, re.S):
        blocks.append((m.group(1), m.group(2)))
    for lang, body in blocks:
        for k, v in re.findall(rf'"([a-z][\w.]*)":\s*(?:{STR}|\{{)', body):
            out[lang][k] = v if v or not body.split(f'"{k}":', 1)[1].lstrip().startswith("{") else None
    return out


class I18nTest(unittest.TestCase):
    """Каждая строка интерфейса — на 4 языках, с одинаковыми {плейсхолдерами}."""

    @classmethod
    def setUpClass(cls):
        cls.d = i18n()

    def test_same_keys_in_every_language(self):
        en = set(self.d["en"])
        self.assertGreater(len(en), 500)
        for lang in LANGS:
            self.assertEqual(sorted(en - set(self.d[lang])), [], f"missing in {lang}")
            self.assertEqual(sorted(set(self.d[lang]) - en), [], f"only in {lang}")

    def test_same_placeholders(self):
        ph = lambda s: sorted(set(re.findall(r"\{(\w+)\}", s or "")))
        bad = [(k, lang) for k, v in self.d["en"].items() if v is not None
               for lang in LANGS if self.d[lang].get(k) is not None and ph(self.d[lang][k]) != ph(v)]
        self.assertEqual(bad, [])

    def test_keys_used_in_code_exist(self):
        """Ключи из t("…") / th("…") в браузере и из Msg("…") / bad("…") на сервере."""
        keys = set(self.d["en"])
                # только целые ключи: t("cl.sort_" + x) собирается на лету и здесь не проверяется
        lit = r'\bth?\("([a-z][\w.]*)"\s*[,)]'
        used = set(re.findall(lit, panel_js.source() + read("app", "static", "share.js")))
        files = [os.path.relpath(os.path.join(d, n), ROOT) for d, _, names in os.walk(os.path.join(ROOT, "app"))
                 for n in names if n.endswith(".py")]
        self.assertIn(os.path.join("app", "api", "exits.py"), files)         # подпапки тоже
        for path in files:
            if os.path.basename(path) not in ("notify.py", "tgbot.py", "sniproxy.py", "tgreq.py"):
                src = read(path)
                used |= set(re.findall(r'\b(?:Msg|bad|UserError|HTTPError\(\d+,)\s*\(?\s*"([a-z]+\.[\w.]+)"\s*[,)]', src))
        self.assertEqual(sorted(k for k in used if k not in keys), [])


class PanelScriptsTest(unittest.TestCase):
    """Код интерфейса разделён на части (app/static/js): все они в index.html, core.js первым, start.js
    последним, и ни одно имя верхнего уровня не объявлено дважды (у let/const это ошибка при загрузке, и
    панель не открылась бы, у function — молча побеждает последняя)."""

    def test_all_parts_loaded_in_order(self):
        names = [os.path.basename(p) for p in panel_js.files()]
        on_disk = sorted(n for n in os.listdir(os.path.join(ROOT, "app", "static", "js")) if n.endswith(".js"))
        self.assertEqual(sorted(names), on_disk)
        self.assertEqual((names[0], names[-1]), ("core.js", "start.js"))

    @staticmethod
    def top_names(src: str) -> list[str]:
        """Имена верхнего уровня: function, class и все имена const/let/var — и после запятой (как top() в
        eslint.config.mjs: объявление читается до «;» вне скобок и строк)."""
        names = re.findall(r"^(?:async\s+)?(?:function\*?|class)\s+([A-Za-z_$][\w$]*)", src, re.M)
        for m in re.finditer(r"^(?:const|let|var)\s+", src, re.M):
            depth, part, quote, i = 0, "", None, m.end()
            while i < len(src):
                c = src[i]
                if quote:
                    i += 2 if c == "\\" else 1
                    quote = None if c == quote else quote
                    continue
                if src.startswith("//", i) or src.startswith("/*", i):
                    end = src.find("\n" if src[i + 1] == "/" else "*/", i)
                    i = len(src) if end < 0 else end + (0 if src[i + 1] == "/" else 2)
                    continue
                if c in "\"'`":
                    quote = c
                elif c in "([{":
                    depth += 1
                elif c in ")]}":
                    depth -= 1
                elif depth == 0 and c in ",;":
                    if mm := re.match(r"\s*([A-Za-z_$][\w$]*)\s*=", part):
                        names.append(mm.group(1))
                    part = ""
                    if c == ";":
                        break
                if depth == 0 and c not in ",;":
                    part += c
                i += 1
        return names

    def test_top_level_names_unique(self):
        # все обычные <script> одной страницы — одно глобальное окружение (theme.js и qrcode.js тоже, глубокая проверка
        # 1.23.0); набор каждой страницы — по её тегам: и личная страница клиента (Л9.07) — повтор имени в share.js
        # оставлял её пустой
        for page, pre in (("index.html", "static/"), ("share.html", "/s/assets/")):
            seen, dup = {}, []
            for f in re.findall(r'<script src="' + re.escape(pre) + r'([\w/.-]+\.js)"', read("app", "static", page)):
                for n in self.top_names(read("app", "static", *f.split("/"))):
                    if n in seen:
                        dup.append(f"{n}: {seen[n]}, {f}")
                    seen.setdefault(n, f)
            self.assertEqual(dup, [], page)
            self.assertIn("I18N", seen, page)
            if page == "index.html":
                self.assertIn("clientsShown", seen)      # имя после запятой («let a = …, b = …») тоже видно
            else:
                self.assertIn("drawQr", seen)


class ExitReferencesTest(unittest.TestCase):
    """Каждое место, которое может указывать на выход, есть и в Store.outbound_refs, и в
    Store.replace_outbound: удаление выхода с заменой не оставляет ссылок на него."""

    def test_delete_with_replace_leaves_no_reference(self):
        R = lambda b: type("R", (), {"json": lambda self: b})()
        legacy_lists(panel.store)
        with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
            panel.engine.reconcile()
            x = exits.add_upstream(R({"name": "X", "config": "socks5://198.51.100.9:1080"}))["id"]
            y = exits.add_upstream(R({"name": "Y", "config": "socks5://198.51.100.10:1080",
                                     "fallback": "up:" + x, "quota_gb": 1, "quota_action": "up:" + x}))["id"]
            pk = panel.engine.clients[0]["public_key"]
            out = "up:" + x
            st0 = panel.store.snapshot()
            try:
                # правило с балансировкой (1.24.0): выход в группе и резерв группы — тоже ссылки
                # «По умолчанию» WireGuard и SOCKS5 (этап 3.1) — тоже ссылки
                panel.store.mutate(lambda st: [st["settings"].setdefault(p, {}).update(route={"default": out}) for p in ("wg", "socks")])
                routing.put_routing(R({"default": out, "rules": [
                    {"lists": ["ru"], "outbound": out},
                    {"lists": ["ir"], "outbound": "direct", "balance": [x, y], "balance_fb": out},
                    # куда трафик правила, когда исчерпан его месячный лимит (1.24.0)
                    {"lists": ["cn"], "outbound": "direct", "quota_gb": 5, "quota_action": out}]}))
                clients.put_client(R({"outbound": out, "rules_mode": "custom",
                                   "rules": [{"lists": ["cn"], "outbound": out}]}), pk)
                # своя балансировка клиента (#93, 1.27.0): выход среди её выходов и её резерв
                pk2 = panel.engine.clients[1]["public_key"]
                clients.put_client(R({"balance": [x, y], "balance_fb": out}), pk2)
                panel.store.mutate(lambda st: st["settings"].setdefault("telegram", {}).update(via=out))
                # каждое место из outbound_refs: умолчание, правило, правило с балансировкой, правило с лимитом, резерв
                # и квота Y, Telegram, клиент, его правило, клиент со своей балансировкой
                self.assertEqual(len(Store.outbound_refs(panel.store.snapshot(), out)), 12)
                exits.del_upstream(R({"replace": "direct"}), x)
                st = panel.store.snapshot()
                self.assertNotIn(f'"{out}"', json.dumps(st))
                self.assertEqual({k: st["routing"]["rules"][1].get(k) for k in ("balance", "outbound", "balance_fb")},
                                 {"balance": [y], "outbound": "up:" + y, "balance_fb": "direct"})
                self.assertEqual(st["routing"]["rules"][2]["quota_action"], "direct")
                self.assertEqual({k: st["clients"][pk2].get(k) for k in ("balance", "outbound", "balance_fb")},
                                 {"balance": [y], "outbound": "up:" + y, "balance_fb": "direct"})
                # копия после удаления восстанавливается (до исправления: «Ошибка в копии: routing.rules»)
                backup.clean_backup_state(backup.make_backup()["state"])
            finally:
                panel.store.mutate(lambda st: st.update(routing=st0["routing"], clients=st0["clients"],
                                                       settings=st0["settings"]))
                for uid in (x, y):
                    if Store.upstream(panel.store.snapshot(), uid):
                        exits.del_upstream(R({"replace": "direct"}), uid)


class RestoreKeepsFieldsTest(unittest.TestCase):
    """Новое поле в state.json нужно и в clean_backup_state: восстановление отбрасывает незнакомые поля."""

    # поля, которые восстановление не переносит намеренно
    DROPPED = {"lists[].addresses", "lists[].checked", "lists[].count", "lists[].error", "lists[].skipped_v6",
               "lists[].updated", "lists[].first", "lists[].unread", "lists[].unread_line",      # пересчитываются при обновлении списков
               "settings.public_host",                  # внешний адрес этого сервера, а не из копии (restore_state)
               "settings.client_host",                  # адрес этого сервера, а не из копии
               "settings.extra_hosts",                  # тоже: дополнительные адреса этого сервера (#37)
               "settings.in_ports", "settings.in_ports.198.51.100.20", "settings.in_ports.198.51.100.20.awg",   # и свои порты этих адресов (этап 4)
               "settings.out_hosts", "settings.out_main",   # исходящие адреса — этого сервера (1.25.0)
               "settings.own_src",                      # с какого адреса выходит сам сервер — тоже
               # у остальных протоколов адреса машины — тоже этого сервера (1.27.0, С10, protos.OWN)
               "settings.wg.client_host", "settings.wg.extra_hosts", "settings.wg.out_hosts", "settings.wg.out_main",
               "settings.socks.client_host", "settings.socks.extra_hosts", "settings.socks.out_hosts",
               "settings.socks.out_main",
               "settings.telegram.backup_last", "settings.telegram.backup_error",
               "await_first"}                           # ждать первого подключения — только на этом сервере

    def test_round_trip(self):
        R = lambda b: type("R", (), {"json": lambda self: b})()
        legacy_lists(panel.store)
        with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
            panel.engine.reconcile()
            x = exits.add_upstream(R({"name": "X", "config": "socks5://198.51.100.9:1080", "quota_gb": 5,
                                     "quota_action": "direct", "routing": {"domains": "a.example"},
                                     "rate_down": 80, "rate_up": 20, "width_down": 300, "width_up": 100,
                                     "quic": True}))["id"]
            # «Запасной адрес сервера» (1.27.0, #70) — только у выхода AmneziaWG и WireGuard
            key = "A" * 42 + "E="
            y = exits.add_upstream(R({"name": "Y", "spare": "203.0.113.7:99", "config": f"[Interface]\nPrivateKey = {key}\nAddress = 10.97.0.2/32\n"
                                      f"[Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 10.0.0.3:51820\n"}))["id"]
            pk = panel.engine.clients[0]["public_key"]
            st0 = panel.store.snapshot()
            try:
                clients.put_client(R({"outbound": "up:" + x, "rules_mode": "custom", "note": "n",
                                   "rules": [{"lists": ["ru"], "outbound": "direct"}]}), pk)
                clients.put_limits(R({"expires": 2_000_000_000, "quota_gb": 4, "period": "total",
                                   "rate_down": 10, "rate_up": 2.5}), pk)
                clients.ensure_share(pk)
                clients.put_client_cps(R({"preset": "stun"}), pk)
                panel.store.mutate(lambda s: s["settings"].update(panel_dns=True, panel_dns_enc="dot",
                                                                 shaping={"down": 100, "up": 50},
                                                                 extra_hosts=["198.51.100.20"], in_ports={"198.51.100.20": {"awg": 443}},
                                                                 out_hosts=["198.51.100.30"], own_src="198.51.100.30"))
                # «Напрямую — второй адрес» у правила клиента и подключение выхода с него (1.25.0)
                exits.edit_upstream(R({"bind": "198.51.100.30"}), x)
                clients.put_client(R({"outbound": "up:" + x, "rules_mode": "custom", "note": "n",
                                      "rules": [{"lists": ["ru"], "outbound": "direct@198.51.100.30"}]}), pk)
                # своя балансировка клиента (#93, 1.27.0)
                clients.put_client(R({"balance": [x, y], "balance_fb": "direct"}), panel.engine.clients[1]["public_key"])
                clients.put_client_host(R({"host": "198.51.100.20"}), pk)
                # сервер звонит клиенту сам (сторона B обратного выхода, 1.27.0, этап 3.1, часть 6б) — запись без прохода и конфига сервера
                panel.store.mutate(lambda s: s.setdefault("dial", {}).__setitem__(pk, "home.example.net:4500"))
                panel.store.mutate(lambda s: s.update(lhost={pk: "192.168.1.10"}))      # «Адрес в ссылке» пользователя SOCKS5
                panel.store.mutate(lambda s: s["routing"].update(balance={"on": True, "skip": [x]}, strict=True))
                # правило с балансировкой (1.24.0) — его поля тоже в копии (без put_routing: тот удалил бы списки
                # других правил, а их ждут следующие тесты)
                panel.store.mutate(lambda s: s["routing"]["rules"].append(
                    {"id": "r_baltest", "lists": ["ru"], "outbound": "up:" + x, "enabled": True, "comment": "",
                     "balance": [x], "balance_fb": "direct"}))
                # свой DNS правила с DoT (1.25.0)
                dl = next(l["id"] for l in panel.store.snapshot()["lists"] if l["kind"] == "domains")
                panel.store.mutate(lambda s: s["routing"]["rules"].append(
                    {"id": "r_dnstest", "lists": [dl], "outbound": "direct", "enabled": True, "comment": "",
                     "dns": ["tls://dns.google#8.8.8.8", "77.88.8.8"]}))
                # «Серверы DNS» с записью по имени (1.27.0, #96): в «client_dns» копии — цифры, весь список — рядом
                panel.store.mutate(lambda s: s["settings"].update(client_dns=["tls://ordns.he.net#74.82.42.42", "9.9.9.9"]))
                # правило «только для …» (1.27.0, этап 3.1): на диске и в копии — settings.rule_protos
                panel.store.mutate(lambda s: s["routing"]["rules"].append(
                    {"id": "r_wgtest", "lists": ["ru"], "outbound": "direct", "enabled": True, "comment": "", "protos": ["wg"]}))
                # клиенты видят контейнеры Docker (1.26.0, Л1.08)
                panel.store.mutate(lambda s: s["settings"].update(docker_visible=True))
                # настройки WireGuard (1.27.0, этап 2.3, С10, С16) — все его поля; выключатель AmneziaWG (часть 1б)
                # (DNS — общий у всех протоколов, этап 2.4, часть 2б: в блоке WireGuard его нет)
                panel.store.mutate(lambda s: s["settings"].update(awg_on=False, wg={
                    "on": False,
                    "docker_visible": True, "client_to_client": True, "client_mtu": 1380, "client_keepalive": "30",
                    "shaping": {"down": 30, "up": 10}, "client_host": "198.51.100.21",
                    "extra_hosts": ["198.51.100.22"], "out_hosts": ["198.51.100.31"], "out_main": "198.51.100.31",
                    "route": {"default": "up:" + x, "balance": {"on": True, "skip": [x]}}}))     # «По умолчанию» (этап 3.1)
                # настройки SOCKS5 (этап 2.4, часть 4в) — все поля его набора (Р26, Р27)
                panel.store.mutate(lambda s: s["settings"].update(socks={
                    "on": True, "docker_visible": True, "shaping": {"down": 40, "up": 20},
                    "accept": {"internet": False, "local": True}, "client_host": "198.51.100.23",
                    "extra_hosts": ["198.51.100.24"], "out_hosts": ["198.51.100.32"], "out_main": "198.51.100.32",
                    "route": {"default": "direct@198.51.100.32", "balance": {"on": False, "skip": [x], "fb": "block"}}}))    # fb — этап 3.2
                st = panel.store.snapshot(texts=True)          # так состояние выглядит в резервной копии
                new = backup.clean_backup_state(st)
            finally:
                panel.store.mutate(lambda s: s.update(clients=st0["clients"], limits=st0["limits"], routing=st0["routing"],
                                                     shares=st0["shares"], cps=st0["cps"], chost=st0.get("chost", {}),
                                                     dial=st0.get("dial", {})))
                panel.store.mutate(lambda s: s.pop("lhost", None))
                panel.store.mutate(lambda s: [s["settings"].pop(k, None) for k in ("panel_dns", "panel_dns_enc", "shaping",
                                                                                   "extra_hosts", "out_hosts", "own_src",
                                                                                   "docker_visible", "wg", "awg_on",
                                                                                   "socks")])
                panel.store.mutate(lambda s: s["settings"].update(client_dns=st0["settings"].get("client_dns") or ["1.1.1.1"]))
                panel.store.mutate(lambda s: s["settings"].update({"wg": st0["settings"]["wg"]})
                                   if "wg" in st0["settings"] else None)
                panel.store.mutate(lambda s: s["settings"].update({"socks": st0["settings"]["socks"]})
                                   if "socks" in st0["settings"] else None)
                panel.store.mutate(lambda s: [s["routing"].pop(k, None) for k in ("balance", "strict")])
                exits.del_upstream(R({"replace": "direct"}), x)
                exits.del_upstream(R({"replace": "direct"}), y)
        self.assertEqual(next(u for u in new["upstreams"] if u["id"] == y)["spare"], "203.0.113.7:99")
        self.assertIn({"outbound": "up:" + x, "balance": [x, y], "balance_fb": "direct"},
                      [{k: c.get(k) for k in ("outbound", "balance", "balance_fb")} for c in new["clients"].values()])

        def walk(a, b, path=""):
            if isinstance(a, dict):
                for k, v in a.items():
                    p = f"{path}.{k}" if path else k
                    if not isinstance(b, dict) or k not in b:
                        yield p
                    else:
                        yield from walk(v, b[k], p)
            elif isinstance(a, list) and isinstance(b, list):
                for i, (u, w) in enumerate(zip(a, b)):
                    yield from walk(u, w, f"{path}[{i}]")
        norm = lambda p: re.sub(r"\[\d+\]", "[]", re.sub(r"\.[A-Za-z0-9+/]{43}=", ".<pk>", re.sub(
            r"shares\.[\w-]{20,}", "shares.<tok>", p)))
        self.assertIn("outbound_src", json.dumps(st))       # в копии адрес — рядом с "direct", как поймёт 1.24.0
        for k in ('"dns_all"', '"dns_at"', '"client_dns_all"'):
            self.assertIn(k, json.dumps(st))                # и DoT своего DNS и общих серверов — рядом с обычными адресами
        self.assertEqual(new["settings"]["client_dns"], ["tls://ordns.he.net#74.82.42.42", "9.9.9.9"])
        self.assertEqual(st["settings"]["rule_protos"], {"r_wgtest": {"protos": ["wg"], "on": True}})
        self.assertEqual([r.get("protos") for r in new["routing"]["rules"] if r["id"] == "r_wgtest"], [["wg"]])
        lost = {norm(p) for p in walk(st, dnsaddr.to_disk(srcaddr.to_disk(protos.to_disk(new))))} - self.DROPPED
        self.assertEqual(sorted(lost), [], "add these fields to clean_backup_state (or to DROPPED with a reason)")


class FormatsTest(unittest.TestCase):
    def test_traffic_format_stays_2(self):
        """Старые панели читают только _v == 2 и игнорируют новые ключи: откат версии не стирает итоги."""
        self.assertEqual(traffic.FORMAT, 2)

    def test_public_assets_whitelist(self):
        """Личная страница клиента (вне секретного пути) грузит только файлы из app.public_files."""
        pages = read("app", "static", "share.html") + read("app", "static", "share.js")
        used = set(re.findall(r'/s/assets/([^"\'?)\s]+)', pages))
        # шрифты из app.css (его грузит и личная страница): адреса относительно /s/assets/
        used |= {u for u in re.findall(r'url\("?([^")]+)"?\)', read("app", "static", "app.css"))
                 if not u.startswith("data:")}
        self.assertTrue(used, "share.html refers to no assets: the pattern above is out of date")
        self.assertEqual(sorted(used - panel.app.public_files), [])
        for f in panel.app.public_files:
            self.assertTrue(os.path.isfile(os.path.join(ROOT, "app", "static", f)), f)


class FunctionImportsTest(unittest.TestCase):
    """Импорт внутри функции (`from .notify import TGREQ`, `from . import webfront`) проверяется, только когда функция
    выполняется, а широкий `except` вызывающего прячет ошибку: после деления engine.py на пакет (1.21.0) так молча
    сломались «Проверка маршрута» (до 1.25.0) и версия модуля ядра без файла версии (проверка 1.25.0, А4). Здесь каждый
    такой импорт в app/ сверяется с файлами без выполнения кода: модуль есть, имя в нём определено."""

    APP = os.path.join(ROOT, "app")

    @staticmethod
    def defined(path: str) -> set:
        import ast
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        names = set()
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(node.name)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                for t in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                    names |= {n.id for n in ast.walk(t) if isinstance(n, ast.Name)}
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                names |= {(a.asname or a.name).split(".")[0] for a in node.names}
        return names

    def module(self, parts: list) -> str | None:
        base = os.path.join(ROOT, *parts)
        for p in (base + ".py", os.path.join(base, "__init__.py")):
            if os.path.exists(p):
                return p
        return None

    def test_imports_inside_functions(self):
        import ast
        import importlib.util
        bad, seen = [], 0
        for d, dirs, names in os.walk(self.APP):
            dirs[:] = [x for x in dirs if x != "__pycache__"]
            for n in names:
                if not n.endswith(".py"):
                    continue
                path = os.path.join(d, n)
                rel = os.path.relpath(path, ROOT)[:-3].split(os.sep)
                pkg = rel[:-1]                          # пакет модуля (у __init__.py — сам пакет)
                with open(path, encoding="utf-8") as f:
                    tree = ast.parse(f.read())
                for fn in ast.walk(tree):
                    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    for node in ast.walk(fn):
                        if isinstance(node, ast.Import):
                            seen += 1
                            for a in node.names:
                                if a.name.split(".")[0] != "app" and importlib.util.find_spec(a.name.split(".")[0]) is None:
                                    bad.append(f"{path}: import {a.name}")
                        elif isinstance(node, ast.ImportFrom):
                            seen += 1
                            if not node.level:
                                if node.module.split(".")[0] != "app":
                                    continue            # стандартная библиотека: её имена здесь не сверяем
                                target = node.module.split(".")
                            else:
                                target = (pkg[:len(pkg) - node.level + 1] if node.level > 1 else pkg) + \
                                    (node.module.split(".") if node.module else [])
                            mod = self.module(target)
                            if mod is None:
                                bad.append(f"{path}: {'.' * node.level}{node.module or ''} — нет модуля {'.'.join(target)}")
                                continue
                            have = self.defined(mod)
                            for a in node.names:
                                if a.name not in have and self.module(target + [a.name]) is None:
                                    bad.append(f"{path}: {'.' * node.level}{node.module or ''} import {a.name} — "
                                               f"нет в {'.'.join(target)}")
        self.assertGreater(seen, 10)
        self.assertEqual(bad, [])


class ProjectRulesTest(unittest.TestCase):
    """Правила из заметок для разработки, которые раньше держались только на памяти."""

    TEXT = (".py", ".js", ".css", ".html", ".md", ".sh", ".yml", ".yaml", ".txt", ".json")

    def files(self, extra: tuple = ()):
        for d, dirs, names in os.walk(ROOT):
            dirs[:] = [x for x in dirs if x not in (".git", "__pycache__", "node_modules", ".ruff_cache", "data")]
            for n in names:
                if n.endswith(self.TEXT + extra):
                    yield os.path.join(d, n)

    def test_no_ai_attribution(self):
        """Никакого упоминания ИИ в файлах репозитория: ни строки соавторства, ни подписи «сделано с помощью»
        (сами строки здесь собраны из частей, чтобы тест не находил себя)."""
        bad = re.compile("co-" + "authored-by|generated " + "with", re.I)
        found = []
        # и файлы без расширения из TEXT: Dockerfile, ruff.toml, eslint.config.mjs, манифест (проверка Л, мелочь)
        for path in self.files(("Dockerfile", ".toml", ".mjs", ".webmanifest", ".nft", ".conf")):
            with open(path, encoding="utf-8", errors="replace") as f:
                if bad.search(f.read()):
                    found.append(os.path.relpath(path, ROOT))
        self.assertEqual(found, [])

    def test_unittest_main_is_last(self):
        """Л3.04: `unittest.main()` посреди файла — запуск файла (python3 tests/test_x.py) находил только классы выше
        этой строки и молча пропускал остальные, отвечая «OK»."""
        import ast
        bad = []
        for n in sorted(os.listdir(os.path.join(ROOT, "tests"))):
            if not (n.startswith("test_") and n.endswith(".py")):
                continue
            body = ast.parse(read("tests", n)).body
            mains = [i for i, x in enumerate(body) if isinstance(x, ast.If) and "__main__" in ast.unparse(x.test)]
            if mains and mains != [len(body) - 1]:
                bad.append(n)
        self.assertEqual(bad, [])

    def test_actions_pinned_by_sha(self):
        """Каждый uses: в workflow закреплён SHA из 40 знаков с комментарием # vN (Dependabot обновляет сам)."""
        wf = os.path.join(ROOT, ".github", "workflows")
        bad = []
        for n in sorted(os.listdir(wf)):
            for i, line in enumerate(read(".github", "workflows", n).splitlines(), 1):
                m = re.match(r"\s*(?:-\s*)?uses:\s*(\S+)(.*)", line)
                if not m or m.group(1).startswith("./"):
                    continue
                if not re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", m.group(1)) \
                        or not re.search(r"#\s*v\d", m.group(2)):
                    bad.append(f"{n}:{i}: {line.strip()}")
        self.assertEqual(bad, [])

    def test_foreign_code_pinned(self):
        """Чужой код в образах — только по отпечатку (1.22.0): FROM — с @sha256, исходники — git fetch по хешу
        коммита из 40 знаков с проверкой rev-parse, без clone по названию версии (его можно переставить на
        другой код). С этапа 2.5 образ один (свой сервер и маршрутизатор — из образа панели): сравнивать версии AmneziaWG
        двух Dockerfile больше не с чем, а второго Dockerfile в репозитории быть не должно."""
        args = {}
        dockerfiles = sorted(os.path.relpath(os.path.join(dp, f), ROOT) for dp, ds, fs in os.walk(ROOT)
                             if not any(x in dp.split(os.sep) for x in (".git", "node_modules"))
                             for f in fs if f == "Dockerfile" or f.endswith(".Dockerfile"))
        self.assertEqual(dockerfiles, ["Dockerfile"])
        for name in dockerfiles:
            text = read(name)
            a = dict(re.findall(r"^ARG (\w+)=(\S+)", text, re.M))
            args[name] = a
            for line in re.findall(r"^FROM (\S+)", text, re.M):
                ref = a.get(line[2:-1], "") if line.startswith("${") else line
                self.assertRegex(ref, r"@sha256:[0-9a-f]{64}$", f"{name}: FROM {line}")
            self.assertNotIn("git clone", text, name)
            # и никакого скачивания мимо отпечатка (Л9.02): curl/wget, ADD по адресу, pip, go install/get по версии
            for ins in re.findall(r"^(?:RUN|ADD)\b(?:.*\\\n)*.*", text, re.M):
                for bad in (r"\bcurl\b", r"\bwget\b", r"^ADD\s+\S*://", r"\bpip3?\s+install\b", r"\bgo\s+(?:install|get)\b"):
                    self.assertNotRegex(ins, bad, f"{name}: {ins[:80]}")
            for sha_arg in re.findall(r'git fetch -q --depth 1 origin "\$\{(\w+)\}"', text):
                self.assertRegex(a.get(sha_arg, ""), r"^[0-9a-f]{40}$", f"{name}: {sha_arg}")
                self.assertIn(f'test "$(git rev-parse HEAD)" = "${{{sha_arg}}}"', text, f"{name}: {sha_arg}")
            self.assertEqual(text.count("git fetch"), len(re.findall(r'git fetch -q --depth 1 origin "\$\{\w+_SHA\}"', text)))

    def test_tests_run_on_the_image_python(self):
        """Python в образе панели (FROM python:3.X-alpine) и python-version у setup-python в release.yml и net-tests.yml —
        одна версия: PR Dependabot меняет только Dockerfile (#45), и тесты шли бы на одной версии, а панель у людей — на
        другой."""
        image = re.search(r"^FROM python:(\d+\.\d+)-alpine@", read("Dockerfile"), re.M)
        self.assertIsNotNone(image)
        for n in ("release.yml", "net-tests.yml"):
            got = re.findall(r'python-version:\s*"?([\d.]+)"?', read(".github", "workflows", n))
            self.assertTrue(got, n)
            self.assertEqual(set(got), {image.group(1)}, n)

    def test_static_loads_nothing_from_other_hosts(self):
        """Браузер не обращается к сторонним хостам: страницы, стили и скрипты панели ничего не грузят с
        чужих адресов (ссылки для перехода по нажатию и адреса в комментариях — можно)."""
        static = os.path.join(ROOT, "app", "static")
        loads = [
            re.compile(r"<(?:script|img|iframe|audio|video|source|embed)[^>]*\ssrc=[\"']?(?:https?:)?//", re.I),
            re.compile(r"<link[^>]*\shref=[\"']?(?:https?:)?//", re.I),
            re.compile(r"url\(\s*[\"']?(?:https?:)?//", re.I),
            re.compile(r"@import\s", re.I),
            re.compile(r"\b(?:fetch|EventSource|WebSocket|importScripts|import)\s*\(\s*[`\"'](?:https?|wss?):", re.I),
            re.compile(r"\bfrom\s+[\"'](?:https?:)?//", re.I),
            re.compile(r"\.src\s*=\s*[`\"'](?:https?:)?//", re.I),
            # и адрес без схемы («//cdn…» — тот же сайт по https), и способы запроса, которые выше не видны (Л9.01)
            re.compile(r"\b(?:fetch|EventSource|WebSocket|importScripts|import)\s*\(\s*[`\"']//", re.I),
            re.compile(r"\bsendBeacon\s*\(|\bXMLHttpRequest\b|\bsrcset\s*=", re.I),
            re.compile(r"<form[^>]*\saction=[\"']?(?:https?:)?//", re.I),
        ]
        found = []
        for d, _, names in os.walk(static):
            for n in names:
                if not n.endswith((".html", ".js", ".css")):
                    continue
                with open(os.path.join(d, n), encoding="utf-8") as f:
                    text = f.read()
                for rx in loads:
                    for m in rx.finditer(text):
                        found.append(f"{n}: {m.group(0)[:80]}")
        self.assertEqual(found, [])

    def test_csp_directives(self):
        """Второй слой той же защиты — заголовок CSP страниц: каждая директива целиком, а не «есть подстрока» (Л9.01:
        «script-src 'self' https://cdn…» и «connect-src *» тест пропускал)."""
        from app import web
        got = {}
        for part in web.CSP.split(";"):
            words = part.split()
            if words:
                got[words[0]] = set(words[1:])
        self.assertEqual(got, {
            "default-src": {"'self'"}, "script-src": {"'self'"}, "style-src": {"'self'", "'unsafe-inline'"},
            "img-src": {"'self'", "data:", "blob:"}, "font-src": {"'self'"}, "connect-src": {"'self'"},
            "object-src": {"'none'"}, "frame-ancestors": {"'none'"}, "base-uri": {"'none'"}, "form-action": {"'self'"}})


    def test_regex_anchors(self):
        """Проверка ввода регулярным выражением — до конца строки \\Z (или fullmatch), а не $: с match знак $ пропускает
        перевод строки в конце, и «ab\\n» из копии попадал в имена наборов nftables (П14 полной проверки 1.25.0)."""
        # разбор кода (Л9.03): шаблон и в f-строке, и склейкой, и в переменной модуля, и на другой строке, чем re.…(
        import ast
        allowed = {("web.py", "route"),        # маршруты: группы [^/]+ и так берут перевод строки, значение проверяет обработчик
                   ("dnsaddr.py", "sub")}      # убирает {?dns} в конце; запись потом проверяет _PATH.match
        found = []

        def text(node, names):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                return node.value
            if isinstance(node, ast.JoinedStr):
                return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                return (text(node.left, names) or "") + (text(node.right, names) or "")
            if isinstance(node, ast.Name):
                return names.get(node.id)
            return None
        for d, _, files in os.walk(os.path.join(ROOT, "app")):
            for n in files:
                if not n.endswith(".py"):
                    continue
                tree = ast.parse(read(os.path.relpath(os.path.join(d, n), ROOT)))
                names = {t.id: v.value for x in tree.body if isinstance(x, ast.Assign)
                         for t in x.targets if isinstance(t, ast.Name)
                         for v in [x.value] if isinstance(v, ast.Constant) and isinstance(v.value, str)}
                for node in ast.walk(tree):
                    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                            and isinstance(node.func.value, ast.Name) and node.func.value.id == "re"
                            and node.func.attr in ("compile", "match", "search", "fullmatch", "sub") and node.args):
                        continue
                    rx = text(node.args[0], names) or ""
                    if re.search(r"(?<!\\)\$", rx):
                        kind = "sub" if node.func.attr == "sub" else "route" if "+ rx +" in ast.unparse(node) else ""
                        if (n, kind) not in allowed:
                            found.append(f"{n}:{node.lineno}: {rx[:60]}")
        self.assertEqual(found, [])

    def test_list_id_from_backup_without_newline(self):
        from app import checks
        from app.web import HTTPError
        st = {"lists": []}
        for bad in ("ab\n", "ab\r\n", "AB"):
            with self.assertRaises(HTTPError, msg=repr(bad)):
                checks.list_id(st, bad, {"kind": "domains", "source": ""})
        self.assertEqual(checks.list_id(st, "ab", {"kind": "domains", "source": ""}), "ab")


    def test_helpers_compiled_in_the_image(self):
        """Программы, которые панель запускает отдельным процессом (…/<имя>.py в app/), — в строке импорта Dockerfile:
        python:alpine без .pyc, и каждый запуск компилировал бы их заново (app/ctflush.py в 1.25.0 там не было)."""
        started = set()
        for d, _, names in os.walk(os.path.join(ROOT, "app")):
            for n in names:
                if n.endswith(".py"):
                    with open(os.path.join(d, n), encoding="utf-8") as f:
                        started |= set(re.findall(r'^.*os\.path\.join\(.*"([a-z_]+)\.py"\)', f.read(), re.M))
        with open(os.path.join(ROOT, "Dockerfile"), encoding="utf-8") as f:
            line = next(ln for ln in f if 'python3 -c "import app.main' in ln)
        self.assertTrue(started)
        for m in sorted(started):
            self.assertIn(f"app.{m}", line, m)



class ReadmeFactsTest(unittest.TestCase):
    """README ×4 (полная проверка 1.25.0, П7, П36, D5): «Фаервол» называет UDP-порт AmneziaWG (без него на хостинге со
    своим фаерволом клиенты не подключатся), есть возврат на прошлую версию и раздел «если что-то не работает»;
    шапка install.sh тоже называет AWGR_SRC_URL; release.yml не соберёт черновик без даты выпуска в CHANGELOG."""
    FILES = {"README.md": ("> **Firewall:**", "### If something doesn't work"),
             "README.ru.md": ("> **Фаервол:**", "### Если что-то не работает"),
             "README.zh.md": ("> **防火墙：**", "### 如果出了问题"),
             "README.fa.md": ("> **فایروال:**", "### اگر چیزی کار نکرد")}

    def test_readmes(self):
        for name, (fw, trouble) in self.FILES.items():
            text = read(name)
            line = next(x for x in text.splitlines() if x.startswith(fw))
            self.assertIn("UDP", line, name)
            self.assertIn(trouble, text, name)
            self.assertIn("AWGR_SRC_URL=https://github.com/r-slashslash/AWG-Router/releases/download/vX.Y.Z/", text, name)
            self.assertIn("100.100.100.200", text, name)
            self.assertIn("168.63.129.16", text, name)            # Azure (Л1.07)
        head = read("install.sh")[:3000]
        self.assertIn("AWGR_SRC_URL=", head)

    def test_changelog_date_checked(self):
        rel = read(".github", "workflows", "release.yml")
        self.assertIn('grep -qE "^## ${v#v} — [0-9]{4}-[0-9]{2}-[0-9]{2}', rel)
        from app.version import VERSION
        self.assertRegex(read("CHANGELOG.md"), rf"\n## {re.escape(VERSION)} — (\d{{4}}-\d{{2}}-\d{{2}}|unreleased)\n")


if __name__ == "__main__":
    unittest.main()

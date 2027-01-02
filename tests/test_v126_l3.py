"""1.26.0, исправления по проверке Л (этап 3 — Л2.06, Л10.03, неудобства, мелочи, добавления владельца) и
оставшиеся тесты к защитам: по классу на находку, каждый тест падает без своего исправления.
python3 -m unittest tests.test_v126_l3"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from tests.test_v125_fix import _chain, _ruleset  # noqa: E402


def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


class DotClosedTest(unittest.TestCase):
    """Л2.06 (подтверждено на Android владельца 2026-12-03): с «Частным DNS: автоматически» телефон находил DoT у
    второго DNS конфига (1.1.1.1) и спрашивал имена мимо DNS на сервере — фильтр по DNS и выход правила для имён не
    действовали. Пока включён «DNS на сервере», TCP и UDP 853 клиентов к любому адресу — отказ (и в правилах «до
    панели»); выключен — как раньше."""

    LINES = ('iifname "awg0" tcp dport 853 reject with tcp reset', 'iifname "awg0" udp dport 853 reject')

    def test_ruleset(self):
        fwd = _chain(_ruleset(dns_to="10.8.1.1"), "c_forward")
        for line in self.LINES:
            self.assertIn(line, fwd)
        self.assertNotIn("853", _ruleset())
        # до любых accept и до перехода к выходу: отказ стоит раньше строк, которые пропускают (Docker, MSS)
        self.assertLess(fwd.index("tcp dport 853"), fwd.index("meta mark"))

    def test_before_the_panel_too(self):
        from tests import test_v121f
        t = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
        t.setUp()
        self.addCleanup(t.doCleanups)
        t.e.store.mutate(lambda st: st["settings"].update(panel_dns=True))
        t.e.tunnel_addr = lambda tg: ("10.8.1.1", "10.8.1.0/24")
        st = t.e.store.snapshot()
        for hold in (True, False):
            fwd = _chain(t.e.build_ruleset(t.t, st, None, hold=hold), "c_forward")
            self.assertIn("tcp dport 853 reject with tcp reset", fwd)
        t.e.store.mutate(lambda st: st["settings"].update(panel_dns=False))
        self.assertNotIn("853", t.e.build_ruleset(t.t, t.e.store.snapshot(), None, hold=True))

    @unittest.skipUnless(shutil.which("nft") and os.geteuid() == 0, "nft -c — только от root")
    def test_kernel_accepts(self):
        p = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], input=_ruleset(dns_to="10.8.1.1"),
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_netns_checks_it(self):
        """Сетевой тест (net-tests) проверяет отказ по-настоящему: TCP и UDP 853 с DNS на сервере и без."""
        src = read("tests", "netns_e2e.py")
        self.assertIn("DoT (TCP 853)", src)
        self.assertIn("DoQ (UDP 853)", src)


class NoNewConfigsOnDnsTest(unittest.TestCase):
    """Л10.03 (решение владельца 2026-12-03, вариант а): включённый «DNS на сервере» перехватывает обычный DNS и прежних
    конфигов (П5), поэтому при его включении (галочкой или «Применить для …») и при смене серверов DNS, пока он включён,
    панель не просит новых конфигов — ни вопросом, ни оранжевой строкой, ни сообщением после «Сохранить»; при
    выключении — просит (первый DNS выданных с ним конфигов перестаёт отвечать)."""

    def test_server_says_when_configs_change(self):
        from app import panel
        panel.engine.reconcile()                                          # демо-сервер (DRY_RUN)
        keys = ("panel_dns", "panel_dns_enc", "client_dns")
        was = {k: panel.store.snapshot()["settings"].get(k) for k in keys}

        def back(st):
            for k, v in was.items():
                if v is None:
                    st["settings"].pop(k, None)
                else:
                    st["settings"][k] = v
        self.addCleanup(lambda: panel.store.mutate(back))
        upd = panel.engine.srv.update_server
        upd({"panel_dns": False, "client_dns": "1.1.1.1, 1.0.0.1"})
        self.assertFalse(upd({"panel_dns": True})["dns_changed"])                       # включили — не нужны
        self.assertFalse(upd({"panel_dns": True, "client_dns": "8.8.8.8"})["dns_changed"])   # при нём — не нужны
        self.assertTrue(upd({"panel_dns": False})["dns_changed"])                       # выключили — нужны
        self.assertTrue(upd({"panel_dns": False, "client_dns": "9.9.9.9"})["dns_changed"])   # без него — нужны

    def test_panel_code(self):
        srv = read("app", "static", "js", "server.js")
        warns = srv.split("function srvFieldWarns", 1)[1].split("\n}\n", 1)[0]
        self.assertIn('show("w-pdns", !!SRV.panel_dns && !pdns);', warns)       # только при выключении
        # сравниваются цифры: записи с именем (1.27.0, #96) в конфиги не идут
        self.assertIn('const dnsMoved = !pdns && d0.filter((x) => !x.includes("://")).join() !== ips.join();', warns)
        js = "".join(read("app", "static", "js", f) for f in ("routing.js", "overview.js"))
        self.assertNotIn("panelDnsAsk", js)                     # вопроса не было и у кнопок стран (их нет с 1.27.0)
        self.assertNotIn("cp.dns_confirm", read("app", "static", "i18n.js"))
        # «Зачем это и как настроить» (Л7.11) убрано: по умолчанию текста нет (владелец 2026-12-13, этап 2.5, часть 2)
        self.assertNotIn('"srv.panel_dns_best"', read("app", "static", "i18n.js"))


class MtuNeedsConfigsTest(unittest.TestCase):
    """Л7.01: MTU и PersistentKeepalive на «Сервере» пишутся в конфиг каждого клиента — та же оранжевая строка, что у
    других таких полей (правило владельца 2026-11-27); второй раз, после «Сохранить», — нет (владелец 2026-12-24)."""

    def test_panel_code(self):
        srv = read("app", "static", "js", "server.js")
        for wid, sel, after in (("w-mtu", "#s-mtu", "</label>"), ("w-ka", "#s-ka", '${awg ? `<span class="hint">')):
            # 1.27.0, Р21: строка — сразу за полем, до подсказки (tests/test_v127_ui.py); у MTU подсказки нет (этап 2.5, часть 2)
            self.assertIn(f'${{needConfigs("{wid}")}}{after}', srv)
            self.assertIn(f'show("{wid}", orig("{sel}") !== null', srv)



class InputChecksTest(unittest.TestCase):
    """Л4.04: «Адрес панели» при доступе через SSH (и без HTTPS) проверяется так же строго, как дополнительные адреса:
    «1.2.3.4:51820», «a:b», «-» — ошибка у поля, а не адрес, который можно выбрать клиенту. Л4.03: порт «²» или «①» —
    ошибка у поля «Порт», а не внутренняя ошибка."""

    def test_panel_host(self):
        from app import users
        for bad in ("1.2.3.4:51820", "a:b", "-", "x", "fe80::1%eth0", "a b"):
            with self.assertRaises(users.UserError, msg=bad):
                users.check_public_host(bad)
        self.assertEqual(users.check_public_host(" [2001:db8::1] "), "2001:db8::1")
        self.assertEqual(users.check_public_host("vpn.example.com"), "vpn.example.com")
        self.assertEqual(users.check_public_host(""), "")

    def test_port_unicode_digits(self):
        from app import panel
        panel.engine.reconcile()
        for raw in ("4782²", "①", "٤٧٨٢٣"):
            with self.assertRaises(Exception) as cm:
                panel.engine.srv.update_server({"port": raw})
            self.assertEqual(getattr(getattr(cm.exception, "msg", None), "key", None), "srv.bad_port", raw)


class SmallThingsTest(unittest.TestCase):
    """Мелочи проверки Л (раздел 6 решений) и неудобства этапа 3: по строке-две в коде, проверяются текстом кода."""

    def test_exit_config_unknown_line(self):
        """Строка, которой awg setconf не знает, — ошибка у поля при сохранении выхода; проход и копия разбирают
        как раньше (сохранённое не перепроверяется)."""
        from app import awgconf
        k = "A" * 43 + "="
        conf = (f"[Interface]\nPrivateKey = {k}\nAddress = 10.9.0.2/32\nJc = 4\n{{i}}\n[Peer]\nPublicKey = {k}\n"
                f"Endpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n{{p}}\n")
        for i, p in (("Foo = 1", ""), ("", "Bar = 2")):
            with self.assertRaises(awgconf.ConfigError):
                awgconf.parse_upstream(conf.format(i=i, p=p), strict=True)
            awgconf.parse_upstream(conf.format(i=i, p=p))
        awgconf.parse_upstream(conf.format(i="HeaderProtectionKey = " + k + "".join(f"\nS{n} = 2{n}" for n in (1, 2, 3, 4)), p="AdvancedSecurity = on"), strict=True)
        self.assertEqual(read("app", "api", "exits.py").count("checks.exit_config(") , 2)
        self.assertEqual(read("app", "api", "exits.py").count("strict=True)"), 2)

    def test_installer(self):
        sh = read("install.sh")
        # Л5.03 (с этапа 2.5 — через image_gone: -f по Id, только когда образом не пользуется ни один контейнер)
        self.assertIn('image_gone "$img"', sh.split("\nuninstall() {", 1)[1].split("\n}\n", 1)[0])
        self.assertIn('  docker image rm -f "$1" >/dev/null 2>&1', sh.split("\nimage_gone() {", 1)[1].split("\n}\n", 1)[0])
        self.assertIn('grep -aE "^$1=" "$ENV_FILE" 2>/dev/null', sh)                        # info не от root
        self.assertIn("punycode", sh.split("DOMAIN_EG=", 1)[1].split("\n", 1)[0])         # кириллический домен
        self.assertNotIn("like AmneziaVPN, the app will see it too", sh)                   # ВЛ5

    def test_unknown_exit_without_internal_id(self):
        import json
        for v in json.loads(json.dumps(read("app", "static", "i18n.js"))).split('"err.unknown_outbound": "')[1:]:
            self.assertNotIn("{value}", v.split('"', 1)[0])

    def test_panel_code(self):
        core, css = read("app", "static", "js", "core.js"), read("app", "static", "app.css")
        rt, cr = read("app", "static", "js", "routing.js"), read("app", "static", "js", "clientrules.js")
        save = rt.split("async function saveRules", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("await refreshKeep();", save)                                        # Л7.10
        self.assertIn("await refreshKeep();", cr.split("async function saveClientRules", 1)[1].split("\n}\n", 1)[0])
        ask = core.split("function ask(", 1)[1].split("\n}\n", 1)[0]
        self.assertIn('dlg.addEventListener("cancel", onCancel);', ask)                    # Л7.12
        self.assertIn("e.preventDefault(); done(false);", ask)
        self.assertRegex(css, r"\.rule-sum \.rule-name \{[^}]*overflow-wrap: anywhere")    # Л7.16
        self.assertIn("tabsShow();", core.split("function render(force = false)", 1)[1].split("\n}\n", 1)[0])   # Л7.22
        self.assertIn("if (tabShown !== tab)", core)
        self.assertIn(".tabs.fade-start::before, .tabs.fade-end::after { visibility: visible; }", css)
        ex = read("app", "static", "js", "exits.js")
        self.assertIn('<label class="btn sm" for="u-file">', ex)                           # Л7.18
        self.assertIn('id="u-file" accept=".conf,.txt,.vpn" hidden', ex)
        self.assertNotRegex(rt.split('id="t-ip"', 1)[1].split(">", 1)[0], r"\brequired\b")
        st = read("app", "static", "js", "settings.js").split("function modalAction", 1)[1][:600]
        self.assertIn('toast(t("sec.code_len"), true);', st)                            # Л7.19
        self.assertIn("markField(", st)
        self.assertNotIn('": " + tm(S.engine.last_error)', core)                           # Л7.20

    def test_decimal_fields_take_comma(self):
        """«1,5» в поле лимита (браузер на английском) становилось «15»: поля с дробью — текстовые, запятая — точка;
        «1e» уходит на сервер и отвергается ошибкой у поля, а не молча снимает лимит (и Л7.23)."""
        import re
        js = "".join(read("app", "static", "js", f) for f in ("clients.js", "exits.js", "routing.js", "server.js"))
        self.assertEqual(re.findall(r'type="number"[^>]*step="any"', js), [])
        self.assertGreaterEqual(js.count('inputmode="decimal"'), 11)
        self.assertIn('if (el.inputMode !== "decimal" || !/[,٫]/.test(el.value)) return;', read("app", "static", "js", "core.js"))
        self.assertRegex(read("app", "static", "js", "clients.js"), r'put\("quota_gb", q, .*, q \|\| null\);')
        from app import checks
        from app.web import HTTPError
        for f, v in ((checks.quota_gb, "1e"), (checks.rate, "1e"), (checks.quota_gb, "1,5")):
            with self.assertRaises(HTTPError):
                f(v)
        self.assertEqual(checks.rate("1.5"), 1.5)


class BotPicturesTest(unittest.TestCase):
    """ВЛ1–ВЛ4 (добавления владельца к 1.26.0): «Сервер» — без подписи, «Выходы» — картинкой с номерами, конфиг — без
    имени клиента, ключ vpn:// — отдельным блоком."""

    def test_exits_picture(self):
        from app import tgbot, tgcard
        self.assertEqual(tgcard.exit_name("🇩🇪 Германия"), "Германия")
        self.assertEqual(tgcard.exit_name("Office NL"), "Office NL")
        self.assertIsNone(tgcard.exit_name("香港"))                     # не нарисовать — только номер
        self.assertIsNone(tgcard.exit_name("خروجی"))
        self.assertIsNone(tgcard.exit_name("Офис 香港"))                # часть имени не нарисовать — только номер
        rows = [(None, None, None, True)] + [(i, s, "Exit", False) for i, s in
                                              enumerate(("up", "wait", "quota", "down", "off"), 1)]
        for lang in tgcard.LANGS:
            png = tgcard.exits(tgbot.TEXTS[lang], lang, {"balance": True, "rows": rows})
            self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
        with self.assertRaises(tgcard.CardError):                     # больше выходов — экран текстом
            tgcard.exits(tgbot.TEXTS["en"], "en", {"rows": [(i, "up", "x", False) for i in range(40)]})

    def test_bot_code(self):
        src = read("app", "tgbot.py")
        ex = src.split("def show_exits", 1)[1].split("\n    def ", 1)[0]
        self.assertIn('self._card(L, "exits"', ex)
        self.assertIn('f"{i}. {self._exit_tagged(u)}{star(\'up:\' + u[\'id\'])}"', ex)
        self.assertIn('self._show_card(c, "exits", png, note', ex)
        sv = src.split("def show_server", 1)[1].split("\n    def ", 1)[0]
        self.assertIn('"" if photo else tr(L, "sv_title")', sv)
        sc = src.split("def send_config", 1)[1].split("\n    def ", 1)[0]
        self.assertNotIn("name=name)", sc.split("tg.act_config")[0])                  # имени нет в подписях
        self.assertIn("whose(dev) + cfg_caption(L, cfg)", sc)
        from app import tgbot
        self.assertEqual(tgbot.vpn_key("en", "vpn://a<b"),
                         tgbot.tr("en", "cfg_link") + "\n<pre>vpn://a&lt;b</pre>")

    def test_support_link(self):
        """ВЛ6: «Поддержать!» — ссылка, а не загрузка; без адреса и пути панели для Telegram."""
        html = read("app", "static", "index.html")
        a = html.split('id="support"', 1)[1].split(">", 1)[0]
        self.assertIn('href="https://t.me/awgr_thanks_bot"', a)
        self.assertIn('target="_blank"', a)
        self.assertIn('rel="noopener noreferrer"', a)
        self.assertNotIn("support", read("app", "static", "share.html"))
        self.assertRegex(read("app", "static", "app.css"), r"@media \(max-width: 560px\) \{ \.support-text \{ display: none; \}")
        # сердце — контур в цвет текста шапки, не знак ♥ (на телефоне он становится красным эмодзи; владелец: «под тон
        # панели, чтобы не выделялось»)
        link = html.split('id="support"', 1)[1].split("</a>", 1)[0]
        self.assertNotIn("♥", link)
        self.assertRegex(link, r'<svg class="support-heart"[^>]*fill="none"[^>]*stroke="currentColor"')



class LimitsSecondPassTest(unittest.TestCase):
    """Л3.08: клиент, отключённый по лимиту или сроку, не включается сам в том же месяце — второй проход после
    отключения (раньше тесты делали один, и поломка условия «лимит больше не исчерпан» / «срок не истёк» молча
    отменяла лимиты)."""

    def test_quota_stays_off(self):
        from tests.test_core import LimitsTest
        e, lim = LimitsTest("test_quota_and_new_month")._engine({"K": {"quota": 100, "period": "month"}}, used=150)
        lim.enforce(e, now=1_000_000)
        self.assertFalse(e.clients[0]["enabled"])
        lim.enforce(e, now=1_000_000 + 60)
        self.assertFalse(e.clients[0]["enabled"])

    def test_expired_stays_off(self):
        from tests.test_core import LimitsTest
        e, lim = LimitsTest("test_expiry_and_manual_enable")._engine({"K": {"expires": 1_000_000}}, used=0)
        lim.enforce(e, now=1_000_001)
        lim.enforce(e, now=1_000_100)
        self.assertFalse(e.clients[0]["enabled"])
        e.store.st["limits"]["K"]["expires"] = 2_000_000        # срок продлили — включается
        lim.enforce(e, now=1_000_200)
        self.assertTrue(e.clients[0]["enabled"])


class ClearShapingTest(unittest.TestCase):
    """Л3.09 (короткая часть): уборка очередей скорости (удаление панели, «Вернуть всё напрямую») снимает только корни
    панели (HANDLE), чужие очереди других интерфейсов остаются."""

    def test_foreign_queues_stay(self):
        from app import config, shaping
        from tests.test_v119 import FakeTarget, SyncShapingTest
        e, t = SyncShapingTest("test_apply_keep_remove").engine(), FakeTarget()
        t.links = {"awg0", "eth0", "docker0"}
        t.qdiscs = [{"kind": "htb", "handle": shaping.HANDLE + ":", "root": True, "dev": "awg0"},
                    {"kind": "fq_codel", "handle": "0:", "root": True, "dev": "eth0"},
                    {"kind": "htb", "handle": "1:", "root": True, "dev": "docker0"}]
        old, config.DRY_RUN = config.DRY_RUN, False
        try:
            e._clear_shaping(t)
        finally:
            config.DRY_RUN = old
        self.assertEqual(sorted(q["dev"] for q in t.qdiscs), ["docker0", "eth0"])


class ClientRuleQuotaTest(unittest.TestCase):
    """Л3.10 (короткая часть): отметка «лимит исчерпан» своего правила клиента ставится в его правило, а не в общее
    с тем же номером; второй проход нового события не даёт."""

    def test_mark_goes_to_the_clients_rule(self):
        from unittest import mock
        from app import panel
        from app.traffic import month_key
        e = panel.engine
        pk = "Q" * 43 + "="
        shared = {"id": "r_s", "lists": ["ru"], "outbound": "direct", "enabled": True}
        own = {"id": "r_s", "lists": ["ru"], "outbound": "direct", "enabled": True, "quota": 1024, "quota_action": "block"}
        st0 = panel.store.snapshot()

        def back(s):
            s["routing"] = st0["routing"]
            s["clients"].pop(pk, None)
        self.addCleanup(lambda: panel.store.mutate(back))
        panel.store.mutate(lambda s: (s["routing"].update(rules=[shared]),
                                      s["clients"].update({pk: {"rules_mode": "custom", "rules": [own]}})))
        racct, e.racct_state = e.racct_state, "ok"
        self.addCleanup(setattr, e, "racct_state", racct)
        events = []
        with mock.patch.object(e, "rule_used", return_value=4096), \
                mock.patch.object(e, "event", side_effect=lambda lv, m: events.append(m.key)):
            e._rule_quotas(panel.store.snapshot())
            e._rule_quotas(panel.store.snapshot())
        st = panel.store.snapshot()
        self.assertEqual(st["clients"][pk]["rules"][0].get("quota_hit"), month_key())
        self.assertNotIn("quota_hit", st["routing"]["rules"][0])
        self.assertEqual(events, ["ev.rule_quota_block"])



class ConnectProxyLocalTest(unittest.TestCase):
    """Л6.07: посредник CONNECT для lego слушает только 127.0.0.1 (панель — в сети хоста: на всех адресах это был бы
    открытый прокси сервера в интернет) и закрывает соединение не с 127.0.0.1."""

    def test_listens_on_loopback_only(self):
        from app import srcnet
        with srcnet.ConnectProxy("127.0.0.1") as px:
            self.assertEqual(px.sock.getsockname()[0], "127.0.0.1")
        self.assertIn('if c.getpeername()[0] != "127.0.0.1":', read("app", "srcnet.py"))


class SmallGuardsTest(unittest.TestCase):
    """Л6.08: права файла 2FA и настроек HTTPS (и при старом временном файле 0644), предел сообщений чата клиента,
    пауза после неверного пароля."""

    def test_totp_file_private(self):
        from unittest import mock
        from app import totp
        d = tempfile.mkdtemp()
        with mock.patch.object(totp, "PATH", os.path.join(d, "totp.json")):
            totp.save({"secret": "X", "on": True})
            self.assertEqual(os.stat(totp.PATH).st_mode & 0o777, 0o600)
            totp.save(None)

    def test_tls_file_private_with_old_tmp(self):
        from unittest import mock
        from app import tlsconf
        d = tempfile.mkdtemp()
        p = os.path.join(d, "tls.json")
        with open(p + ".tmp", "w") as f:                  # временный файл от прошлой записи — с правами 0644
            f.write("{}")
        os.chmod(p + ".tmp", 0o644)
        with mock.patch.object(tlsconf, "path", lambda: p):
            tlsconf.update(cf_token="secret-token-123456789012345")
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)

    def test_client_chat_rate(self):
        from tests.test_v122 import ClientBotTest
        from tests.test_v19 import msg
        t = ClientBotTest("test_invite_binds_chat_and_shows_card")
        ClientBotTest.setUpClass()
        t.setUp()
        self.addCleanup(t.doCleanups)
        t.tg.updates = [msg("/start " + t.tok, chat="5011"), msg("/start " + t.tok, chat="5011", uid=2)]
        t.bot._client_t.clear()
        t.bot.poll_once(t.c, timeout=0)                  # два сообщения подряд — ответ на одно
        self.assertEqual(len([p for p in t.to("5011") if p.get("text")]), 1)

    def test_pause_after_wrong_password(self):
        from unittest import mock
        from app.api import auth
        from app.web import HTTPError
        with mock.patch.object(auth.time, "sleep") as sl, mock.patch.object(auth.notifier, "event"):
            with self.assertRaises(HTTPError):
                auth._failed("203.0.113.250", "err.bad_password")
        sl.assert_called_once_with(1)



def _node(code: str) -> str:
    from tests.test_v125_fix import _node as node
    return node(code)


def _fn(src: str, head: str) -> str:
    from tests.test_v125_fix import _fn as fn
    return fn(src, head)


class FaIsolationTest(unittest.TestCase):
    """Л7.21: в персидском латинские куски изолированы — подстановки t() (U+2068…U+2069) и куски в самих строках
    (числа через дефис, «/udp», «.x», «{a}:{b}», «X=…», путь меню, «/29» — U+2066…U+2069). Без изоляции браузер их
    переставляет: «35-25», «udp/51820»."""

    def test_iso_in_t(self):
        src = read("app", "static", "i18n.js")
        out = _node('const LANGS = {fa: {dir: "rtl"}, ru: {dir: "ltr"}}; let LANG = "fa";\n' + _fn(src, "function _iso(x)")
                    + '\nconsole.log(JSON.stringify([_iso("a.example:443"), (LANG = "ru", _iso("a.example:443"))]));')
        import json
        self.assertEqual(json.loads(out), ["\u2068a.example:443\u2069", "a.example:443"])

    def test_latin_pieces_in_fa_strings(self):
        import json
        import re
        from tests.test_rules import i18n
        pat = re.compile(r"\d-\d|\}/[a-z]|\}\.[a-z]|\}:\{|=\{|[A-Za-z] ← [A-Za-z]|(?<![\w./])/\d")
        bad = []
        for k, v in i18n()["fa"].items():
            if not v or k.endswith("_ph"):                    # заполнители полей dir="ltr"
                continue
            v = json.loads('"' + v + '"')
            for m in pat.finditer(v):
                b = v[:m.start()]
                if b.count("\u2066") + b.count("\u2068") <= b.count("\u2069"):
                    bad.append((k, v[max(0, m.start() - 10):m.end() + 10]))
        self.assertEqual(bad, [])
        self.assertIn("(\u2066.net\u2069", read("app", "static", "i18n.js"))  # ls.domains_hint


class CodeDigitsTest(unittest.TestCase):
    """Л7.24: код 2FA персидскими, арабскими и полноширинными цифрами — в ASCII (иначе `\\D` выбрасывал их, и вход с
    персидской клавиатуры молча не проходил)."""

    def test_code_digits(self):
        import json
        src = read("app", "static", "js", "core.js")
        out = _node(_fn(src, "function codeDigits(v)") + '\nconsole.log(JSON.stringify(["۱۲۳ ۴۵۶", "١٢٣٤٥٦", '
                    '"１２３４５６", "12-34 56"].map(codeDigits)));')
        self.assertEqual(json.loads(out), ["123456"] * 4)


class QrAndFileTest(unittest.TestCase):
    """Л7.25: QR — из целых точек экрана, не меньше QR_MIN_MODULE_PX (дробный размер сканер на Android читает плохо),
    файл конфига — application/octet-stream (с text/plain Android сохранял «.conf.txt»): окно клиента и личная
    страница."""

    def test_qr_modules_are_whole_pixels(self):
        stub = ("const QR_TARGET_CSS_PX = 300, QR_MIN_MODULE_PX = 3, QR_QUIET_MODULES = 4, QR_QUIET_MODULES_DARK = 6, "
                "QR_DARK_PAD_CSS_PX = 24; const out = []; let W = 0, DPR = 1;\n"
                "const window = {get devicePixelRatio() { return DPR; }};\n"
                "function themeDark() { return false; }\n"
                "function getComputedStyle() { return {paddingLeft: '12', borderLeftWidth: '1'}; }\n"
                "const document = {createElement: () => ({getContext: () => ({fillRect() {}}), "
                "toDataURL: () => 'x'})};\n"
                "const qr = {getModuleCount: () => 41, isDark: () => false};\n"
                "const qrCodes = new Map();\n")
        for f in (("app", "static", "js", "clients.js"), ("app", "static", "share.js")):
            src = read(*f)
            run = ("for (const dpr of [1, 1.5, 2, 2.625, 3]) for (const w of [260, 320, 375, 412, 800, 1280]) {"
                   " DPR = dpr; W = w; const img = {style: {}, parentElement: {style: {}, parentElement: {clientWidth: w}}};"
                   " qrCodes.set(img, qr); const c = []; const de = document.createElement;"
                   " document.createElement = () => { const x = de(); c.push(x); return x; };"
                   " drawQr(img); document.createElement = de; out.push(c[0].width / 49); }\n"
                   "console.log(JSON.stringify(out));")
            import json
            got = json.loads(_node(stub + _fn(src, "function drawQr(img)") + "\n" + run))
            self.assertTrue(all(float(x).is_integer() and x >= 3 for x in got), (f, got))

    def test_file_is_octet_stream(self):
        for f in (("app", "static", "js", "clients.js"), ("app", "static", "share.js")):
            self.assertIn('new Blob([text], { type: "application/octet-stream" })', read(*f))



class PollGuardsTextTest(unittest.TestCase):
    """Л7.26 (короткая часть): защиты опроса — по тексту кода (поведение в браузере не тестируем, решение 2026-12-03):
    старый ответ не показывается после нового, под открытым окном состояние ждёт в pendingS, опрос — setTimeout
    после прошлого, ожидание опроса не вечно, набранное в полях возвращается после перерисовки."""

    def test_core(self):
        core = read("app", "static", "js", "core.js")
        ref = _fn(core, "async function refresh(auto = false, saved = null)")
        self.assertIn("const seq = ++stateSeq;", ref)
        self.assertIn("if (seq < stateShown) return;", ref)
        self.assertIn("stateShown = seq;", ref)
        self.assertRegex(ref, r"\} else if \(auto && S && anyModal\(\)\) \{[^}]*pendingS = data;")
        self.assertIn("&& Date.now() - lastTyping < 15000) return;", ref)               # человек печатает
        poll = _fn(core, "function schedulePoll(")
        self.assertIn("setTimeout(", poll)
        self.assertNotIn("setInterval", core)
        self.assertIn("AbortSignal.timeout(", core)
        typed = _fn(core, "function typedFields(skip)")
        self.assertIn("el.value !== el.defaultValue", typed)
        self.assertIn("if (auto) render(); else renderKeep(saved);", ref)                 # решения Ч, Ч6.08
        keep = _fn(core, "async function refreshKeep(btn)")
        self.assertIn('await refresh(false, btn && (btn.closest(".panel") || btn.parentElement));', keep)


class EscTest(unittest.TestCase):
    """Л7.27: esc() панели и личной страницы экранирует & < > " ' (имена клиентов и выходов идут в разметку)."""

    def test_esc(self):
        import json
        for f in (("app", "static", "js", "core.js"), ("app", "static", "share.js")):
            head = "function esc(v)"
            out = _node(_fn(read(*f), head) + '\nconsole.log(JSON.stringify([esc(\'<a href="x">&\\\'\'), esc(null), '
                        'esc(0)]));')
            self.assertEqual(json.loads(out), ["&lt;a href=&quot;x&quot;&gt;&amp;&#39;", "", "0"], f)


class ListGuardsTest(unittest.TestCase):
    """Л8.07 (короткая часть): ответ больше предела без Content-Length (chunked) — отказ, а не обрезанный список;
    «Проверка маршрута» видит новое содержимое переписанного списка; список с ошибкой — не чаще раза в 15 минут."""

    def test_chunked_too_large(self):
        from unittest import mock
        from app import lists

        class R:
            status = 200
            headers = {"Transfer-Encoding": "chunked"}

            def __init__(self):
                self.left = 5000

            def read1(self, n):
                k = min(n, self.left, 700)
                self.left -= k
                return b"1.2.3.0/24\n"[:1] * k

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False
        with mock.patch.object(lists.srcnet, "urlopen", lambda req, t: R()):
            with self.assertRaises(lists.TooLarge):
                lists._fetch_direct("https://example.com/l.txt", limit=1000)

    def test_matcher_sees_new_content(self):
        from app import lists
        lid = "l_test_l807"
        self.addCleanup(lambda: os.path.exists(lists.path_for(lid)) and os.remove(lists.path_for(lid)))
        lists.save_cidrs(lid, ["10.1.0.0/16"])
        os.utime(lists.path_for(lid), (1_000_000, 1_000_000))
        m = lists.Matcher()
        self.assertTrue(m.contains(lid, "10.1.2.3"))
        lists.save_cidrs(lid, ["10.2.0.0/16"])
        os.utime(lists.path_for(lid), (2_000_000, 2_000_000))
        self.assertFalse(m.contains(lid, "10.1.2.3"))
        self.assertTrue(m.contains(lid, "10.2.2.3"))

    def test_failed_list_retry_pause(self):
        import time
        from unittest import mock
        from app import lists
        from app.engine import Engine
        e = Engine.__new__(Engine)
        now = time.time()
        st = {"settings": {}, "lists": [
            {"id": "l_a", "kind": "url", "updated": 0, "checked": now - 300, "error": {"$t": "x", "p": {}}},
            {"id": "l_b", "kind": "url", "updated": 0, "checked": now - 1000, "error": {"$t": "x", "p": {}}}]}
        e.store = mock.Mock(snapshot=lambda: st)
        e.event, e.trigger = mock.Mock(), mock.Mock()
        with mock.patch.object(lists, "refresh", return_value={}) as rf:
            e.refresh_lists(only_due=True)
        self.assertEqual([c.args[0]["id"] for c in rf.call_args_list], ["l_b"])


if __name__ == "__main__":
    unittest.main()

"""Тексты панели: по умолчанию текста нет (владелец 2026-12-13; CLAUDE.md, правило 12 → «Тексты панели»; DEVELOPMENT.md,
«Rules» → «No text unless it is needed»). Остаётся только то, без чего не заработает: ограничение, которое проверяет сервер,
последствие, которого не видно, команда, почему недоступно — одной короткой фразой.

Сторож от разрастания (этап 2.5, часть 2 — после чистки всех текстов `i18n.js`): длина каждой строки, число и общий объём
подсказок, запрещённые фразы («нажмите», «перейдите на вкладку», «можно изменить потом», «не волнуйтесь» и их переводы),
примеры в полях. Пределы — по итогу чистки. Поднять предел — решение, а не правка «чтобы позеленело»: новая подсказка
только если без неё не заработает (и тогда — короче прежних)."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ("ru", "en", "zh", "fa")
STR = r'"((?:[^"\\]|\\.)*)"'

# самая длинная строка после чистки этапа 2.5 (ru — 139 знаков): длиннее — уже не «одна короткая фраза»
MAX_LEN = {"ru": 140, "en": 145, "zh": 80, "fa": 165}
# подсказки, подзаголовки, пояснения и примеры в полях — по имени ключа
HINT_KEY = re.compile(r"(?:hint|_sub$|subtitle|_ph$|_note$|_how$|_why$|_text$|_text_main$)")
# Предел поднят один раз — ответ владельца Г 2026-12-16 (решения Ч): строки Ч3б.04 (srv.socks_port_hint), Ч2б2.08, Ч2б2.10,
# Ч6.21 и Ч6.22. После чистки (этап 2.5, часть 2) было 59 и ru 3020, en 3250, zh 1395, fa 3165; до неё — 133.
# Второй раз и один на весь этап 3.1 — «да» 2026-12-19 (часть 2б): 61 → 63 и объём +5 % под подсказки #70 (часть 5); сама часть
# 2б одну убрала (сейчас 60). Не понадобится — опустить до фактического числа в части 7
# Третий и один на весь этап 3.2 — «да» 2026-12-23 12:11: 63 → 65, новые — только cl.awg_hint (Р9) и cl.dial_hint (сторона B), обе
# поставила часть 4. Опущен до того, что вышло, частью 6 — мерка владельца 2026-12-24 14:16: «оставить только то, что пользователь среднего
# уровня не догадается» (было 65 и ru 3456, en 3702, zh 1582, fa 3575)
# Четвёртый — одна подсказка «да» 2026-12-26 (этап 4): ra.relay_hint, «Пересылать на {адрес}:{порт}», — порт сервера случайный, самому не угадать
# Пятый — две в окне «Готовые правила» (владелец 2026-12-26 13:32, этап 5.1): cp.cascade_hint и cp.ip_hint — зачем это и какие правила добавятся
# Шестой, один на все исправления Я, — слова владельца и макеты 2026-12-31: cl.dial_need_hint (Р66, чат 6д) и cp.single_hint (чат 7в); знаки —
# сразу до итога: с «Проверкой IP» его словами (Р65) и подсказками чатов 2а, 4а, 4г
HINT_COUNT = 55
HINT_CHARS = {"ru": 3144, "en": 3365, "zh": 1443, "fa": 3251}
# очевидное, убранное частью 6 этапа 3.2: не возвращать ни под этим именем, ни с этими словами
GONE = """ls.cc_hint ls.asn_hint ls.cidrs_hint srv.ka_hint_wg srv.side_client_hint login.code_hint cl.expires_hint bk.enc_hint tls.custom_hint
    srv.in_extra_hint srv.socks_subnet_hint ra.in_text ra.in_text_main ra.in_note ra.exits_text ex.kind_locked bk.sub bk.restore_what share.sx_step2
    cl.need_link srv.need_links toast.relink cl.host_saved cl.cps_saved ra.in_moved dv.proto_warn srv.off_saved eng.server_auto
    tg.backup_pw_none toast.reimport sec.step2 app.how toast.reconnect""".split()
# «нужен новый конфиг» и «нужна новая ссылка» — только там, где по самому полю этого не видно (маскировка, MTU, PersistentKeepalive, DNS, звонок
# сервера), и о том, что панель сделала сама (I1 при обновлении, порт из копии занят)
NEW_CONFIG = {
    "ru": r"(?i)нов\w+ (?:конфиг|ссылк)|импортировать",
    "en": r"(?i)\bnew (?:configs?|links?)\b|re-import",
    "zh": r"新的?(?:配置|链接)|重新导入",
    "fa": r"(?:پیکربندی|لینک|پیوند)(?:‌های)? تازه",
}
NEW_CONFIG_KEYS = {"srv.need_configs", "srv.pdns_on_configs", "cl.need_config", "srv.cps_template_hint", "ev.cps_upgraded",
                   "ev.restored_port_kept", "ev.restored_port", "ev.restored_port_socks",
                   "cl.links_renew", "cl.links_renew_confirm", "share.gone"}      # «Создать новые ссылку и приглашение?», «Попросите новую»
# пример в поле — только поиск в окне входящего адреса («Имя или адрес»: что ищется, а не пример)
PLACEHOLDER_KEYS = {"ra.find_ph"}
# что делает кнопка, дорога по вкладкам, «можно потом», успокаивания — на каждом языке
BANNED = {
    "ru": r"(?i)можно измен|нажмите|нажав|перейдите|на вкладк|во вкладк|не волнуйтесь|не беспокойтесь|подробности (?:—|в)",
    "en": r"(?i)\bcan be changed later|\bpress\b|\bclick|\bgo to\b|\bon the \w+ tab\b|don't worry|no need to worry|details (?:in|are in)",
    "zh": r"可以稍后|稍后可|点击|前往|标签页|选项卡|不用担心|别担心|详见|详情见",
    "fa": r"» را بزنید|بعداً می‌توان|بروید|در زبانه|زبانهٔ|نگران نباشید|جزئیات در",
}


def read(*path) -> str:
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


def dicts(js: str) -> dict[str, dict[str, str]]:
    """Строки словарей i18n.js как в файле: язык → {ключ: строка} (формы множественного числа не берутся)."""
    out = {lang: {} for lang in LANGS}
    main = js[js.index("const I18N = {"):]
    main = main[:main.index("\n};")]
    parts = re.split(r"\n  (ru|en|zh|fa): \{", main)
    blocks = list(zip(parts[1::2], parts[2::2]))
    for m in re.finditer(r"Object\.assign\(I18N\.(\w+), \{(.*?)\n\}\);", js, re.S):
        blocks.append((m.group(1), m.group(2)))
    for lang, body in blocks:
        for k, v in re.findall(rf'"([a-z][\w.]*)":\s*{STR}', body):
            out[lang][k] = v
    return out


def ui_code() -> str:
    """Разметка панели и личной страницы: app/static/js/*.js, share.js, index.html."""
    d = os.path.join(ROOT, "app", "static", "js")
    return "".join(read("app", "static", "js", n) for n in sorted(os.listdir(d)) if n.endswith(".js")) + \
        read("app", "static", "share.js") + read("app", "static", "index.html")


class NoTextUnlessNeededTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.js = read("app", "static", "i18n.js")
        cls.d = dicts(cls.js)

    def test_loader_sees_every_language(self):
        for lang in LANGS:
            self.assertGreater(len(self.d[lang]), 1000, lang)

    def test_every_text_is_short(self):
        for lang in LANGS:
            long = sorted((len(v), k) for k, v in self.d[lang].items() if len(v) > MAX_LEN[lang])
            self.assertEqual(long, [], f"{lang}: длиннее {MAX_LEN[lang]} знаков — одной короткой фразой")

    def test_hints_do_not_grow(self):
        for lang in LANGS:
            hints = {k: v for k, v in self.d[lang].items() if HINT_KEY.search(k)}
            self.assertLessEqual(len(hints), HINT_COUNT, f"{lang}: новая подсказка — только если без неё не заработает")
            self.assertLessEqual(sum(len(v) for v in hints.values()), HINT_CHARS[lang], lang)

    def test_the_obvious_does_not_come_back(self):
        for lang in LANGS:
            self.assertEqual([k for k in GONE if k in self.d[lang]], [], lang)
        code = ui_code()
        self.assertEqual([k for k in GONE if f'"{k}"' in code], [])

    def test_dropped_connections_are_not_announced(self):
        """Решение владельца 2026-12-27 (6): «Открытые соединения оборвутся» после «Сохранить» не говорить — ни панели, ни боту. Сами
        соединения при смене пути обрываются, как и раньше. Осталось только о SOCKS5: у его подсети и при восстановлении копии."""
        words = {"ru": r"(?i)соединени\w+[^.]* оборв", "en": r"(?i)connections\b[^.]* (?:drop|break|close)", "zh": r"连接[^。]*断开",
                 "fa": r"اتصال‌های[^.]* قطع"}
        bot = telegram_texts("tgbot.py")
        for lang in LANGS:
            self.assertEqual({k for k, v in self.d[lang].items() if re.search(words[lang], v)}, {"srv.socks_subnet_restart", "bk.restore_socks_hint"}, lang)
            self.assertEqual([k for k, v in bot[lang].items() if re.search(words[lang], v)], [], lang)
        self.assertNotIn("reconnect", ui_code())

    def test_new_config_is_said_only_where_it_is_not_seen(self):
        for lang in LANGS:
            said = {k for k, v in self.d[lang].items() if re.search(NEW_CONFIG[lang], v)}
            self.assertEqual(said - NEW_CONFIG_KEYS, set(), lang)
            self.assertIn("srv.need_configs", said, lang)

    def test_questions_before_deleting_are_only_questions(self):
        """«Удалить … навсегда?», «Сменить пароль?» — без «его конфиг перестанет работать»; в боте — так же."""
        bot = telegram_texts("tgbot.py")
        for lang in LANGS:
            for k in ("cl.delete_confirm", "dv.delete_confirm", "dv.delete_all", "cl.sx_ask", "srv.restart_confirm"):
                self.assertRegex(self.d[lang][k], r"^[^?？؟]+[?？؟]\Z", (lang, k))
            self.assertRegex(bot[lang]["del_ask"], r"^[^?？؟]+[?？؟]\Z", lang)

    def test_banned_phrases(self):
        for lang in LANGS:
            bad = sorted(k for k, v in self.d[lang].items() if re.search(BANNED[lang], v))
            self.assertEqual(bad, [], f"{lang}: что делает кнопка, дорога по вкладкам, «можно потом», успокаивания")

    def test_no_examples_in_fields(self):
        keys = {k for k in self.d["en"] if k.endswith("_ph")}
        self.assertEqual(keys, PLACEHOLDER_KEYS)
        code = ui_code()
        # пример прямо в разметке: placeholder="203.0.113.10", ta.placeholder = "socks5://…"
        lit = re.findall(r'placeholder="([^"$]+)"', code) + re.findall(r'\.placeholder = "([^"]+)"', code)
        self.assertEqual(lit, [])


# Бот, уведомления и установщик (этап 2.5, часть 2б). Тексты Telegram — словари TEXTS в app/tgbot.py и app/notify.py
# (читаются разбором исходника: импорт панели здесь не нужен), у многострочных — каждая строка отдельно; предел — тот же,
# что у панели. Дорога по вкладкам («Система» → «Резервная копия», System → Backup) — отдельно от запрещённых фраз.
PATH = {
    "ru": r"«[^»]+» →",
    "en": r"\b(?:Overview|Clients|Exits|Routing|Server|System) →",
    "zh": r"「[^」]+」\s*→|(?:系统|服务器|客户端|出口|路由)\s*→",
    "fa": r"«[^»]+» ←|(?:سیستم|سرور|کلاینت‌ها|خروجی‌ها|مسیریابی) ←",
}
# установщик говорит только по-английски: строки step/ok/warn/die/kfail/echo для людей; самая длинная после чистки — 208
# (модуль ядра не собрался: причина, где журнал, «ничего не изменено»)
INSTALL_MAX = 210
INSTALL_BANNED = (r"(?i)\bpress\b|\bclick|don't worry|no need to worry|can be changed later|you can do it later"
                  r"|\b(?:Overview|Clients|Exits|Routing|Server|System) →")


def telegram_texts(name: str) -> dict[str, dict[str, str]]:
    """TEXTS модуля app/<name>.py как в исходнике: язык → {ключ: текст}."""
    import ast
    tree = ast.parse(read("app", name))
    node = next(n.value for n in tree.body if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "TEXTS" for t in n.targets))
    return ast.literal_eval(node)


def installer_messages() -> list[str]:
    """Строки install.sh для людей: первый аргумент step, ok, warn, die, kfail и echo — с хотя бы двумя словами."""
    src = read("install.sh")
    found = re.findall(r'(?m)(?:^|[;&|{(]\s*|then\s+|else\s+|\s)(?:step|ok|warn|die|kfail|echo)\s+' + STR, src)
    return [m for m in found if re.search(r"[A-Za-z]{3,} [a-z]", m)]


class TelegramTextsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = {"tgbot": telegram_texts("tgbot.py"), "notify": telegram_texts("notify.py")}

    def lines(self, name, lang):
        return [(k, ln) for k, v in self.t[name][lang].items() for ln in v.split("\n")]

    def test_loader_sees_every_language(self):
        for name, least in (("tgbot", 150), ("notify", 50)):
            for lang in LANGS:
                self.assertGreater(len(self.t[name][lang]), least, (name, lang))

    def test_every_text_is_short(self):
        for name in self.t:
            for lang in LANGS:
                long = sorted((len(ln), k) for k, ln in self.lines(name, lang) if len(ln) > MAX_LEN[lang])
                self.assertEqual(long, [], f"{name} {lang}: длиннее {MAX_LEN[lang]} знаков — одной короткой фразой")

    def test_banned_phrases_and_tab_paths(self):
        for name in self.t:
            for lang in LANGS:
                bad = sorted(k for k, v in self.t[name][lang].items()
                             if re.search(BANNED[lang], v) or re.search(PATH[lang], v))
                self.assertEqual(bad, [], f"{name} {lang}: что делает кнопка, дорога по вкладкам, «подробности в панели»")


class InstallerTextsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = installer_messages()

    def test_loader_sees_the_messages(self):
        self.assertGreater(len(self.m), 150)

    def test_every_message_is_short(self):
        long = sorted((len(m), m[:60]) for m in self.m if len(m) > INSTALL_MAX)
        self.assertEqual(long, [], f"длиннее {INSTALL_MAX} знаков")

    def test_banned_phrases(self):
        self.assertEqual([m for m in self.m if re.search(INSTALL_BANNED, m)], [],
                         "«press», «don't worry», «можно потом», дорога по вкладкам панели")


if __name__ == "__main__":
    unittest.main()

"""1.27.0, этап 5.1, экраны Р39–Р45: место под скорость клиента (#95), «Мбит/с» у обеих скоростей, виды выходов, «Подключение к серверам»,
«Движок AmneziaWG» при выключенном AmneziaWG, слова не рвутся. Высоту строк и переносы смотрит браузер, здесь — разметка и стили, без которых беда
вернётся. python3 -m unittest tests.test_v127_s51b"""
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
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import config, selfupdate, system, wginput  # noqa: E402
from app.api import state as api_state  # noqa: E402

import test_v127_s32e as s32e  # noqa: E402
from node_page import STATIC, page  # noqa: E402

TEXT, row = s32e.TEXT, s32e.row


def css() -> str:
    with open(os.path.join(STATIC, "app.css"), encoding="utf-8") as f:
        return re.sub(r"(?s)/\*.*?\*/", "", f.read())


class SpeedTest(unittest.TestCase):
    """Р39, Р40 (#95)."""

    def test_the_place_is_kept_only_for_those_online(self):
        cs = [row("Ka", "Анна", ago=5), row("Kb", "Борис", ago=9000), row("Kc", "Вера"), row("Kd", "Глеб", ago=5, on=False)]
        got = page('render(); return $$("#cl-rows tr").map((r) => [r.dataset.pk, $$(".cl-speed", r).length]);', s32e.st(cs))
        self.assertEqual(sorted(got), [["Ka", 1], ["Kb", 0], ["Kc", 0], ["Kd", 0]])

    def test_the_empty_place_has_its_size(self):
        """Пустая строка не прячется, высота и ширина — заданы: без них строка и столбцы дёргались бы."""
        self.assertNotRegex(css(), r"\.cl-speed:empty")
        rule = re.search(r"\n\.cl-speed \{([^}]*)\}", css()).group(1)
        for prop in ("display: block", "height: ", "line-height: ", "min-width: ", "white-space: nowrap"):
            self.assertIn(prop, rule)

    def test_unit_at_both(self):
        want = {"ru": "↓ 8,7 Мбит/с ↑ 0,1 Мбит/с", "en": "↓ 8.7 Mbit/s ↑ 0.1 Mbit/s", "zh": "↓ 8.7 Mbit/s ↑ 0.1 Mbit/s", "fa": "↓ ۸٫۷ مگابیت/ث ↑ ۰٫۱ مگابیت/ث"}
        for lang, w in want.items():
            s = s32e.st([row("Ka", "Анна", ago=5)])
            s["speeds"] = {"Ka": [1087500, 12500]}
            self.assertEqual(page(TEXT + 'render(); return text($(".cl-speed"));', s, lang=lang), w)
        got = page('return [rateHtml(80, 20), rateHtml(0, 20), rateHtml(0, 0), speedHtml({ speed: [0, 12500000], rate_down: 500 })].map((h) => h.replace(/<[^>]+>/g, ""));', s32e.st([]))
        self.assertEqual(got, ["↓ 80 Мбит/с ↑ 20 Мбит/с", "↑ 20 Мбит/с", "", "↓ 100 / 500 Мбит/с ↑ 0 Мбит/с"])

    def test_the_arrow_is_outside_the_number(self):
        """В персидском стрелка стоит перед числом, как у трафика: внутри bdi она оказалась бы между числом и «Мбит/с»."""
        self.assertEqual(page('return mbpsHtml(["↓ 12 / 80"]);', s32e.st([])), '<span class="nowrap spd">↓ <bdi dir="ltr">12 / 80</bdi> Мбит/с</span>')

    def test_the_speed_comes_and_goes(self):
        s = s32e.st([row("Ka", "Анна", ago=5)])
        s["speeds"] = {"Ka": [1087500, 12500]}
        got = page(TEXT + 'render(); const a = text($(".cl-speed")); S.speeds = {}; fillSpeeds(); return [a !== "", $$(".cl-speed").length, text($(".cl-speed"))];', s)
        self.assertEqual(got, [True, 1, ""])


def up(uid, kind="awg", version="3.1", **kw):
    return {"id": uid, "name": uid.upper(), "num": 1, "enabled": True, "kind": kind, "version": version, "endpoint": "198.51.100.1:1", "fallback": "block",
            "health": {"healthy": True}, "speed": [0, 0], "traffic": {}, "refs": [], "quota_action": "notify", **kw}


KINDS = [up("nl"), up("de"), up("warp", version=None), up("usa", "socks5", None)]


class ExitKindsTest(unittest.TestCase):
    """Р41: «Все / AmneziaWG / WireGuard / SOCKS5» над карточками выходов."""
    CODE = TEXT + '''const names = () => $$(".exit h3 bdi").map(text), seg = () => $$("#ex-kinds button").map((b) => [b.dataset.pickKind, text(b.children[0]), text(b).split(" · ")[1], b.getAttribute("aria-pressed")]);
const pick = (k) => press($$("[data-pick-kind]").find((b) => b.dataset.pickKind === k));\n'''

    def go(self, code, ups=KINDS):
        s = s32e.st([])
        s.update({"upstreams": ups, "acct": {"state": "ok"}, "direct_traffic": {}})
        return page(self.CODE + "render(); " + code, s, tab="exits")

    def test_buttons_and_the_choice(self):
        got = self.go('const a = seg(), n = $$(".exit").length; await pick("wg"); const b = names(), w = $$(".exit").length; await pick("socks"); const c = names(); await pick(""); return [a, n, b, w, c, names()];')
        self.assertEqual(got[0], [["", "Все", "4", "true"], ["awg", "AmneziaWG", "2", "false"], ["wg", "WireGuard", "1", "false"], ["socks", "SOCKS5", "1", "false"]])
        self.assertEqual(got[1:], [5, ["WARP"], 1, ["USA"], ["NL", "DE", "WARP", "USA"]])        # «Напрямую» — только во «Все»

    def test_one_kind_no_buttons(self):
        self.assertEqual(self.go('return [seg(), names()];', ups=KINDS[:2]), [[], ["NL", "DE"]])
        self.assertEqual(self.go('return seg();', ups=[]), [])

    def test_a_new_exit_is_never_hidden(self):
        """Выбран SOCKS5, добавили AmneziaWG — «Все»; добавили ещё один SOCKS5 — выбор остаётся: он и так виден."""
        new = json.dumps(up("fi"))
        got = self.go(f'await pick("socks"); S.upstreams = [...S.upstreams, {new}]; render(); return [names().includes("FI"), exitKind];')
        self.assertEqual(got, [True, ""])
        got = self.go(f'await pick("socks"); S.upstreams = [...S.upstreams, {{...{new}, kind: "socks5"}}]; render(); return [names(), exitKind];')
        self.assertEqual(got, [["USA", "FI"], "socks"])

    def test_the_kind_is_gone(self):
        got = self.go('await pick("wg"); S.upstreams = S.upstreams.filter((u) => u.id !== "warp"); render(); return [names(), exitKind];')
        self.assertEqual(got, [["NL", "DE", "USA"], ""])

    def test_the_poll_keeps_the_choice(self):
        self.assertEqual(self.go('await pick("wg"); render(); render(); return names();'), ["WARP"])

    def test_an_unreadable_exit_is_in_all(self):
        got = self.go('const a = names(); await pick("awg"); const b = names(); await pick("wg"); return [a.length, b, names()];', ups=[*KINDS, up("bad", None, None, config_error="x")])
        self.assertEqual(got, [5, ["NL", "DE"], ["WARP"]])

    def test_speed_on_two_lines(self):
        """Р42: каждая сторона — своей строкой: карточка не меняет высоту, когда числа растут."""
        self.assertEqual(self.go('return $$(".speed2").map((b) => b.children.length);'), [2, 2, 2, 2])
        self.assertRegex(css(), r"\.speed2 > span \{ display: block; \}")

    def test_words_are_not_torn(self):
        """Р45: слово переносится целиком; «↓ 128 ГБ» и «↑ 14 ГБ» не рвутся."""
        self.assertNotIn("break-all", re.search(r"\.kv > div > b \{([^}]*)\}", css()).group(1))
        self.assertEqual(page('return arrows({ month_tx: 1024, month_rx: 0 }).replace(/ (?=(КБ|Б|байт))/g, " ");', s32e.st([])).count('<span class="nowrap">'), 2)


class ServersCardTest(unittest.TestCase):
    """Р43, Р44."""
    AT = {"awg": {"at": "amnezia-awg2", "iface": "awg0", "conf": "/opt/amnezia/awg/awg0.conf"}, "wg": {"at": "awg-router-wg", "iface": "awgw0", "conf": "/opt/amnezia/wg/awgw0.conf"},
          "socks": {"at": "awg-router-socks"}}
    ENG = {"module": {"loaded": True, "ok": True, "version": "3.1"}, "server": "kernel", "exits_now": "kernel", "exits_wg": None, "min": "3.1"}

    def card(self, on, servers=None, lang="ru", **st):
        s = s32e.st([], on=on)
        s.update({"servers": {**{p: "on" if p in on else "off" for p in ("awg", "wg", "socks")}, **(servers or {})}, "servers_at": self.AT, "awg_engine": self.ENG,
                  "target": {"container": "amnezia-awg2", "kind": "container", "iface": "awg0", "conf": "/opt/amnezia/awg/awg0.conf", "exists": True, "off": "awg" not in on},
                  "engine": {"last_reconcile": 0, "last_apply": 0}, **st})
        return page(TEXT + '''const el = document.createElement("div"); el.innerHTML = viewSystem(); const b = $$(".section", el).find((x) => $("#reapply", x));
          return [text($("h2", b)), $$(".kv > div", b).map((x) => [text(x.children[0]), text(x.children[1])]).filter((x) => !["Последняя проверка", "Правила применены"].includes(x[0]))];''', s, lang=lang, tab="system")

    def test_awg_alone_as_before(self):
        self.assertEqual(self.card(("awg",)), ["Подключение к серверу", [["Контейнер", "amnezia-awg2"], ["Интерфейс клиентов", "awg0"], ["Конфиг", "/opt/amnezia/awg/awg0.conf"], ["Движок", "модуль ядра 3.1"]]])

    def test_every_server_that_is_on(self):
        wg, socks = ["WireGuard", "awg-router-wg · awgw0 · /opt/amnezia/wg/awgw0.conf"], ["SOCKS5", "awg-router-socks"]
        self.assertEqual(self.card(("wg", "socks")), ["Подключение к серверам", [wg, socks]])
        self.assertEqual(self.card(("wg",)), ["Подключение к серверам", [wg]])
        self.assertEqual(self.card(("awg", "wg", "socks"))[1], [["AmneziaWG", "amnezia-awg2 · awg0 · /opt/amnezia/awg/awg0.conf"], wg, socks, ["Движок AmneziaWG", "модуль ядра 3.1"]])

    def test_one_that_does_not_work(self):
        got = self.card(("awg", "wg"), servers={"wg": "down"})[1]
        self.assertEqual([x[0] for x in got], ["AmneziaWG", "WireGuard · не работает", "Движок AmneziaWG"])
        self.assertEqual(self.card(("awg", "wg"), servers={"awg": "hand"})[1][0][0], "AmneziaWG · остановлен командой Docker")

    def test_all_off_and_unknown(self):
        self.assertEqual(self.card(()), ["Подключение к серверам", []])
        self.assertEqual(self.card(("wg",), servers_at={})[1], [["WireGuard", "не найден"]])

    def test_the_state_names_them(self):
        """Имена и файлы — настоящие, в обоих режимах, и у того, что не работает."""
        srv = mock.Mock(kind="container", base_kind="container", container="amnezia-awg2", iface="awg0", conf_path="/c/awg0.conf")
        with mock.patch.object(api_state.users, "server_of", lambda t, p="awg": srv):
            got = api_state._servers_at(mock.Mock(kind="router"))
        self.assertEqual(got, {"awg": {"at": "amnezia-awg2", "iface": "awg0", "conf": "/c/awg0.conf"}, "wg": {"at": config.WG_NAME, "iface": config.WG_IFACE, "conf": wginput.CONF},
                               "socks": {"at": config.SOCKS_NAME}})
        srv = mock.Mock(kind="host", base_kind="host", container="host", iface="awg0", conf_path="/etc/awg0.conf")
        with mock.patch.object(api_state.users, "server_of", lambda t, p="awg": srv), mock.patch.object(wginput, "host_dir", return_value="/opt/awg-router/awg-server/wg"):
            got = api_state._servers_at(mock.Mock(kind="host"))
        self.assertEqual((got["awg"]["at"], got["wg"]), ("awg-quick@awg0", {"at": system.WG_UNIT, "iface": config.WG_IFACE, "conf": "/opt/awg-router/awg-server/wg/awgw0.conf"}))
        self.assertEqual(api_state._servers_at(None), {})

    def test_the_poll_never_asks_docker(self):
        """Режим хоста, папка установки ещё не известна, а Docker молчит: ответ на опрос его не спрашивает (ждал бы до 10 с, и панель
        выглядела бы отключённой) — путь появится, когда его узнает проход."""
        srv = mock.Mock(kind="host", base_kind="host", container="host", iface="awg0", conf_path="/etc/awg0.conf")
        with mock.patch.object(api_state.users, "server_of", lambda t, p="awg": srv), mock.patch.object(config, "WG_HOST_DIR", ""), \
                mock.patch.object(selfupdate, "_dir", None), mock.patch.object(system, "docker_api", side_effect=AssertionError("Docker")) as ask:
            self.assertEqual(api_state._servers_at(mock.Mock(kind="host"))["wg"], {"at": system.WG_UNIT, "iface": config.WG_IFACE, "conf": ""})
            ask.assert_not_called()
            with mock.patch.object(selfupdate, "_dir", "/opt/awg-router"):
                self.assertEqual(api_state._servers_at(mock.Mock(kind="host"))["wg"]["conf"], "/opt/awg-router/awg-server/wg/awgw0.conf")

    def test_the_engine_of_a_server_that_is_off(self):
        """Сервер выключен — «выключен», а не движок; выходы AmneziaWG работают сами, их строка прежняя."""
        def rows(off, state, server="kernel"):
            s = s32e.st([])
            s.update({"awg_engine": {**self.ENG, "server": server}, "target": {"off": off}, "servers": {"awg": state}})
            return page(TEXT + 'const el = document.createElement("div"); el.innerHTML = engineSection(); return $$(".kv > div", el).map((x) => text(x.children[1]));', s, tab="server")
        self.assertEqual(rows(True, "off"), ["выключен", "загружен, версия 3.1", "модуль ядра"])
        self.assertEqual(rows(True, "hand")[0], "остановлен командой Docker")
        self.assertEqual(rows(False, "on")[0], "модуль ядра")
        self.assertEqual(rows(False, "on", None)[0], "не запущен")


if __name__ == "__main__":
    unittest.main()

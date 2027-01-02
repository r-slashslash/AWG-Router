"""1.27.0, этап 4, часть 3: окна своих портов и пересылки (#58; Р31–Р38) — «Маршрутизация» → «Адреса сервера» и окно входящего адреса, выбор адреса
у клиента, «Выходной сервер подключается к» в окне обратного выхода, строка на «Сервере». Окна — в node на маленькой странице (node_page.py), состояние
там, где важны его поля, — настоящее, от API. Каждая защита — тестом, который краснеет при её поломке. python3 -m unittest tests.test_v127_s43"""
import json
import os
import sys
import tempfile
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import inaddr  # noqa: E402
from app.api import state as api_state  # noqa: E402

import test_v127_s32e as s32e  # noqa: E402
import test_v127_s42 as s42  # noqa: E402
from node_page import page  # noqa: E402

A1, A2, RL, PANEL, V6 = "203.0.113.5", "203.0.113.20", "relay.example.com", "panel.example.com", "2001:db8::20"
row, TEXT = s32e.row, s32e.TEXT
PORT = {"awg": 47823, "wg": 6184}
ERR = {"$t": "srv.port_busy", "p": {"port": 443}}
CARDS = TEXT + 'const cards = () => $$("[data-addr-in]").map((b) => [b.dataset.addrIn, !!b.dataset.main, $$(".pill", b).map(text), $$(".small", b).map(text), b.classList.contains("down")]);\n'
# открыть карточку нажатием: какая она по счёту, решает страница
OPEN = CARDS + '''const open = async (h, main = false) => { await press($$("[data-addr-in]").find((b) => b.dataset.addrIn === h && !!b.dataset.main === main)); return $("#modal"); };
const ports = () => $$("[data-port]").map((x) => [x.dataset.port, text(x.parentElement.children[0]), x.value, x.placeholder]);
const hints = () => $$("[data-relay-to]").filter((x) => !x.hidden).map(text);
const sent = () => LOG.filter((x) => x[1] === "addr-in").map((x) => x[2]);\n'''


def state(awg=(A2, RL), wg=(A2, RL), socks=(), ports=None, on=("awg", "wg"), host=None, mains=None, known=None, clients=None, port=PORT, panel=None):
    """Состояние с адресами: ports — hosts.ports, host — {ключ клиента: выбранный адрес}, known — что панель знает об адресах."""
    cs = clients if clients is not None else [row("Ka", "Анна"), row("Kb", "Борис"), row("Kc", "Роутер", "wg", ip="10.9.1.2"), row("Ks", "Прокси", "socks")]
    for c in cs:
        c["host"] = (host or {}).get(c["public_key"])
    s = s32e.st([c for c in cs if c["proto"] in on], on=on)
    by = {}
    for p, extra in (("awg", awg), ("wg", wg), ("socks", socks)):
        d = (mains or {}).get(p, A1)
        by[p] = {"default": d, "choices": list(dict.fromkeys([*([panel] if panel else []), d, *extra])), "extra": list(extra), "port": port.get(p)}
    s["hosts"] = {"default": by["awg"]["default"], "choices": by["awg"]["choices"], "by_proto": by, "ports": ports or {}}
    s["addrs"] = {"system": {"ip": A1, "seen": A1, "cc": "de"}, "mains": {}, "uses": {}, "out": [], "in": known if known is not None else [{"ip": A2, "state": "ok", "ours": True}]}
    return s


BOTH = {A2: {"awg": 443, "wg": 8443}, RL: {"relay": True, "awg": 5000, "wg": 5001}}


def routing(code, s, **kw):
    return page(code, s, tab="routing", **kw)


class CardsTest(unittest.TestCase):
    """«Адреса сервера»: адреса всех протоколов, свои порты, «пересылка»."""

    def test_ports_and_forwarding(self):
        got = routing(CARDS + "return cards();", state(ports=BOTH, host={"Ka": A2, "Kc": RL}))
        self.assertEqual(got, [[A1, True, ["основной"], ["В конфигах у 1 клиента"], False],
                               [A2, False, [], ["В конфигах у 1 клиента: Анна", "AmneziaWG — порт 443 · WireGuard — порт 8443"], False],
                               [RL, False, ["пересылка"], ["В конфигах у 1 клиента: Роутер", "AmneziaWG — порт 5000 · WireGuard — порт 5001"], False]])

    def test_without_own_ports_as_before(self):
        """Строка с портами — только у адреса со своим портом (Р34); домен без пересылки — «домен»."""
        got = routing(CARDS + "return cards();", state())
        self.assertEqual([x[2:4] for x in got], [[["основной"], ["В конфигах у 3 клиентов"]], [[], ["Ни у кого в конфиге"]], [["домен"], ["Ни у кого в конфиге"]]])

    def test_one_protocol_needs_no_name(self):
        got = routing(CARDS + "return cards();", state(ports={A2: {"awg": 443, "wg": 8443}}, on=("awg",)))
        self.assertEqual(got[1][3][1], "порт 443")                      # и порт выключенного WireGuard здесь ни при чём

    def test_addresses_of_every_protocol(self):
        """Адрес, который есть только у WireGuard или SOCKS5, раньше здесь не показывался; выключенного — нет."""
        s = lambda on: state(awg=(), wg=(A2,), socks=(RL,), on=on, host={"Kc": A2, "Ks": RL})  # noqa: E731
        got = routing(CARDS + "return cards();", s(("awg", "wg", "socks")))
        self.assertEqual([(x[0], x[3][0]) for x in got], [(A1, "В конфигах у 2 клиентов"), (A2, "В конфигах у 1 клиента: Роутер"), (RL, "В конфигах у 1 клиента: Прокси")])
        self.assertEqual([x[0] for x in routing(CARDS + "return cards();", s(("awg",)))], [A1])

    def test_mains_that_differ(self):
        got = routing(CARDS + "return cards();", state(awg=(), wg=(), mains={"wg": A2}))
        self.assertEqual([(x[0], x[1], x[2], x[3]) for x in got],
                         [(A1, True, ["основной — AmneziaWG"], ["В конфигах у 2 клиентов"]), (A2, True, ["основной — WireGuard"], ["В конфигах у 1 клиента"])])

    def test_the_same_address_with_its_own_port(self):
        """Р33: тот же IP второй карточкой; кому он выбран — там, остальные — на основном."""
        got = routing(CARDS + "return cards();", state(awg=(A1,), wg=(), ports={A1: {"awg": 443}}, on=("awg",), host={"Kb": A1}))
        self.assertEqual([(x[0], x[1], x[3]) for x in got], [(A1, True, ["В конфигах у 1 клиента"]), (A1, False, ["В конфигах у 1 клиента: Борис", "порт 443"])])

    def test_picked_the_main_address(self):
        """Клиенту выбран адрес, который с тех пор стал основным (второй карточки у него нет): он — на основном, а не нигде."""
        got = routing(CARDS + "return cards();", state(host={"Ka": A1}))
        self.assertEqual(got[0][3], ["В конфигах у 3 клиентов"])

    def test_the_panels_own_address(self):
        """Адрес панели — не тот, что в конфигах: клиенту его выбрать можно, и карточка у него есть, как раньше."""
        s = state(awg=(), wg=(), panel=PANEL, host={"Ka": PANEL})
        got = routing(OPEN + '''const c = cards(); const m = await open("panel.example.com"); const w = [$$("[data-port]", m).length, !!$("#ra-relay")]; await press("#ra-ok"); return [c, w, sent()];''', s)
        self.assertEqual([(x[0], x[1], x[3][0]) for x in got[0]], [(A1, True, "В конфигах у 2 клиентов"), (PANEL, False, "В конфигах у 1 клиента: Анна")])
        self.assertEqual(got[1:], [[0, False], [{"host": PANEL, "main": False, "clients": ["Ka"]}]])

    def test_a_port_that_is_not_open(self):
        s = state(ports={A2: {"awg": 443, "wg": 8443, "err": {"awg": "nft: Operation not supported"}}})
        got = routing(OPEN + '''const c = cards()[1]; const m = await open("203.0.113.20"); return [c, $$(".bad-text", m).map(text), text($("[data-port=awg]").parentElement)];''', s)
        bad = "Порт 443 не открыт: nft: Operation not supported"
        self.assertEqual((got[0][3][0], got[0][4], got[1]), (bad, True, [bad]))
        self.assertIn(bad, got[2])
        # занят — без «Порт 443 не открыт: Порт 443 …»
        got = routing(CARDS + "return cards()[1][3][0];", state(ports={A2: {"awg": 443, "err": {"awg": ERR}}}))
        self.assertEqual(got, "Порт 443 уже занят на этом сервере.")

    def test_the_state_in_the_window(self):
        """«Работает» / «Не работает»; причины нет — без «: —»; порт не открыт — «Работает» нет: рядом красная строка о порте."""
        def shown(known, ports=None):
            return routing(OPEN + 'await open("203.0.113.20"); const s = $("#ra-state"); return s && text(s);', state(known=[{"ip": A2, **known}], ports=ports))
        self.assertEqual(shown({"state": "ok"}), "Работает")
        self.assertEqual(shown({"state": "bad", "error": {"$t": "addr.gone", "p": {}}}), "Не работает: адреса больше нет в системе сервера")
        self.assertEqual(shown({"state": "bad"}), "Не работает")
        self.assertEqual(shown({"state": "checking"}), "Проверяется…")
        shut = {A2: {"awg": 443, "err": {"awg": ERR}}}
        self.assertIsNone(shown({"state": "ok"}, shut))
        self.assertEqual(shown({"state": "bad"}, shut), "Не работает")

    def test_forwarding_over_a_port_that_is_not_open(self):
        """Строки состояния нет — галочка «Это другой сервер» работает всё равно."""
        got = routing(OPEN + '''await open("203.0.113.20"); $("#ra-relay").checked = true; $("#ra-relay").fire("change"); await press("#ra-ok"); return sent()[0].relay;''',
                      state(ports={A2: {"awg": 443, "err": {"awg": ERR}}}))
        self.assertIs(got, True)

    def test_a_forwarder_as_the_main_address(self):
        """Пересыльщик — «Входящий адрес сервера»: и карточка, и окно говорят «пересылка», а не «проверяется…» без конца; пересылать — на этот сервер."""
        s = state(ports={RL: {"relay": True}}, mains={"awg": RL, "wg": RL})
        got = routing(OPEN + '''const c = cards().filter((x) => x[0] === "relay.example.com").map((x) => [x[1], x[2]]);
          await open("relay.example.com", true); const m = $("#ra-state").hidden; closeModal(); await open("relay.example.com"); return [c, m, !!$("#ra-relay"), hints()];''', s)
        self.assertEqual(got, [[[True, ["основной", "пересылка"]], [False, ["пересылка"]]], True, True, [f"Пересылать на {A1}:47823", f"Пересылать на {A1}:6184"]])


class WindowTest(unittest.TestCase):
    def test_ports(self):
        got = routing(OPEN + '''await open("203.0.113.20"); return [ports(), hints(), $("#ra-relay").checked, $("#ra-state").hidden];''', state(ports={A2: {"awg": 443}}))
        self.assertEqual(got, [[["awg", "Порт для AmneziaWG", "443", "47823"], ["wg", "Порт для WireGuard", "", "6184"]], [], False, False])

    def test_one_protocol(self):
        got = routing(OPEN + '''await open("203.0.113.20"); return ports();''', state(on=("awg",)))
        self.assertEqual(got, [["awg", "Порт (UDP)", "", "47823"]])

    def test_only_who_has_the_address(self):
        """Поле порта и клиенты — у протоколов, у которых этот адрес в списке."""
        got = routing(OPEN + '''await open("203.0.113.20"); return [ports().map((x) => x[0]), $$("#ra-rows [data-pk]").map((x) => x.dataset.pk)];''', state(awg=(RL,), wg=(A2,)))
        self.assertEqual(got, [["wg"], ["Kc"]])

    def test_the_main_address_has_no_ports(self):
        got = routing(OPEN + '''await open("203.0.113.5", true); const n = [ports().length, !!$("#ra-relay")]; await press("#ra-ok"); return [n, sent()];''', state(awg=(A1,), wg=(), ports={A1: {"awg": 443}}, host={"Kb": A1}))
        self.assertEqual(got, [[0, False], [{"host": A1, "main": True, "clients": ["Ka", "Kc"]}]])

    def test_the_same_address_window(self):
        """Второй вход на основном адресе: поле порта есть, «другой сервер» — нет."""
        got = routing(OPEN + '''await open("203.0.113.5"); const n = [ports(), !!$("#ra-relay")]; await press("#ra-ok"); return [n, sent()];''',
                      state(awg=(A1,), wg=(), ports={A1: {"awg": 443}}, host={"Kb": A1}, on=("awg",)))
        self.assertEqual(got, [[[["awg", "Порт (UDP)", "443", "47823"]], False], [{"host": A1, "main": False, "clients": ["Kb"], "ports": {"awg": "443"}}]])

    def test_forwarding(self):
        """Отметили — под каждым портом, куда пересылать, а строки «есть на сервере» нет; сняли — как было."""
        got = routing(OPEN + '''await open("203.0.113.20"); const box = $("#ra-relay"), at = () => [hints(), $("#ra-state").hidden], out = [at()];
          box.checked = true; box.fire("change"); out.push(at()); await press("#ra-ok"); out.push(sent()[0].relay);
          await open("203.0.113.20"); $("#ra-relay").checked = true; $("#ra-relay").fire("change"); $("#ra-relay").checked = false; $("#ra-relay").fire("change"); out.push(at()); return out;''', state())
        self.assertEqual(got, [[[], False], [[f"Пересылать на {A1}:47823", f"Пересылать на {A1}:6184"], True], True, [[], False]])

    def test_forwarding_is_open_when_it_is_on(self):
        got = routing(OPEN + '''await open("relay.example.com"); return [$("#ra-relay").checked, hints(), $("#ra-state").hidden];''', state(ports=BOTH))
        self.assertEqual(got, [True, [f"Пересылать на {A1}:47823", f"Пересылать на {A1}:6184"], True])

    def test_forward_to_ipv6_and_to_an_unknown_port(self):
        got = routing(OPEN + '''await open("relay.example.com"); return hints();''', state(ports=BOTH, mains={"awg": V6}, port={"awg": 47823}))
        self.assertEqual(got, [f"Пересылать на [{V6}]:47823"])          # порт WireGuard не прочитан — строки нет, а не «null»

    def test_an_address_of_this_server_is_no_other(self):
        """Галочки нет у адреса, который стоит на этом сервере без панели (Р32), и у исходящего; панель поставила его сама — есть."""
        has = lambda known, out=(): routing(OPEN + f'''S.addrs.out = {list(out)}.map((ip) => ({{ ip, state: "ok", ours: false }})); await open("203.0.113.20"); return !!$("#ra-relay");''', state(known=known))  # noqa: E731
        self.assertEqual([has([{"ip": A2, "state": "ok", "ours": o}]) for o in (True, False)], [True, False])
        self.assertTrue(has([{"ip": A2, "state": "bad", "ours": False}]))
        self.assertTrue(has([]))
        self.assertFalse(has([], [A2]))

    def test_a_proxy_only_address(self):
        """У SOCKS5 своего порта у адреса нет, а «другой сервер» — есть: иначе панель поставила бы его адрес к себе."""
        got = routing(OPEN + '''await open("relay.example.com"); $("#ra-relay").checked = true; const n = ports().length; await press("#ra-ok"); return [n, sent()];''',
                      state(awg=(), wg=(), socks=(RL,), on=("awg", "wg", "socks"), host={"Ks": RL}))
        self.assertEqual(got, [0, [{"host": RL, "main": False, "clients": ["Ks"], "relay": True}]])

    def test_saved(self):
        got = routing(OPEN + '''await open("203.0.113.20"); set("[data-port=awg]", "4a43 "); set("[data-port=wg]", ""); const v = $("[data-port=awg]").value;
          const b = $("#ra-rows [data-pk=Kc]"); b.checked = true; await press("#ra-ok"); return [v, sent(), TOASTS(), !!$("#modal").open];''', state(ports=BOTH, host={"Ka": A2}))
        self.assertEqual(got, ["443", [{"host": A2, "main": False, "clients": ["Ka", "Kc"], "ports": {"awg": "443", "wg": ""}, "relay": False}], ["Настройки сохранены"], False])

    def test_the_port_of_a_switched_off_protocol_stays(self):
        """WireGuard выключен: его поля в окне нет, но «Сохранить» его порта не стирает."""
        got = routing(OPEN + '''await open("203.0.113.20"); await press("#ra-ok"); return [ports().map((x) => x[0]), sent()[0].ports];''', state(ports={A2: {"awg": 443, "wg": 8443}}, on=("awg",)))
        self.assertEqual(got[1], {"awg": "443", "wg": 8443})

    def test_clients_that_are_not_in_the_window_stay(self):
        """WireGuard выключен, а его клиенту выбран этот адрес; у AmneziaWG адрес основной, а у клиента WireGuard — дополнительный: «Сохранить» их
        не трогает — а кого в окне сняли, того снимает."""
        s = state(on=("awg",), host={"Ka": A2, "Kb": A2})
        s["clients"] += [row("Kc", "Роутер", "wg", ip="10.9.1.2", host=A2), row("Kd", "Мама", "wg", ip="10.9.1.3", host=None)]
        got = routing(OPEN + '''await open("203.0.113.20"); const n = $$("#ra-rows [data-pk]").length; $("#ra-rows [data-pk=Kb]").checked = false; await press("#ra-ok"); return [n, sent()[0].clients];''', s)
        self.assertEqual(got, [2, ["Ka", "Kc"]])
        s = state(awg=(), wg=(A1,), mains={"wg": A2}, host={"Kc": A1})
        self.assertEqual(routing(OPEN + '''await open("203.0.113.5", true); await press("#ra-ok"); return sent()[0].clients;''', s), ["Ka", "Kb", "Kc"])

    def test_a_refusal_is_at_its_field(self):
        srv = 'if (u === "addr-in") throw Object.assign(new Error("Порт 443 на этом сервере занят."), { field: "ports.wg" }); return {};'
        got = routing(OPEN + '''await open("203.0.113.20"); await press("#ra-ok"); return [$$("[data-port]").map((x) => x.classList.contains("invalid")), TOASTS(), !!$("#modal").open, $("#ra-ok").disabled];''',
                      state(ports=BOTH), srv=srv)
        self.assertEqual(got, [[False, True], ["Порт 443 на этом сервере занят."], True, False])

    def test_where_a_client_is_now(self):
        got = routing(OPEN + '''await open("relay.example.com"); return $$("#ra-rows .addr-row").map(text);''', state(ports=BOTH, host={"Ka": A2, "Kc": RL}))
        self.assertEqual(got, [f"Анна AWG 10.8.1.97сейчас {A2}:443", f"Борис AWG 10.8.1.98сейчас {A1}", "Роутер WG 10.9.1.2"])

    def test_the_address_is_gone(self):
        """Адрес убрали на другом устройстве, а карточка ещё на экране."""
        self.assertFalse(routing('openAddrIn("203.0.113.99", false); return !!$("#modal").open;', state()))

    def test_four_languages(self):
        for lang, want in (("en", ["Port for AmneziaWG", f"Forward to {A1}:47823"]), ("zh", ["AmneziaWG 端口", f"转发到 {A1}:47823"]), ("fa", ["درگاه", "فوروارد به"])):
            got = routing(OPEN + '''await open("relay.example.com"); return [ports()[0][1], hints()[0]];''', state(ports=BOTH), lang=lang)
            self.assertTrue(all(w in g for w, g in zip(want, got)), got)


class RealStateTest(s42.ApiTest):
    """Окно на настоящем ответе API: имена полей у страницы и у сервера — одни."""

    def test_window_on_the_real_state(self):
        self.put(host=A2X, clients=[self.KA], main=False, ports={"awg": 443})
        self.panel.engine.in_server_ports = {"awg": s42.P, "wg": s42.W}
        s = state(on=("awg", "wg"), clients=[row(self.KA, "a"), row(self.KB, "b"), row(self.KW, "w", "wg")])
        real = api_state._state_view()
        s["hosts"] = json.loads(json.dumps(real["hosts"]))
        for c in s["clients"]:
            c["host"] = self.panel.engine.srv.own_host(self.st(), c["public_key"], c["proto"])
        got = routing(OPEN + f'''const c = cards().map((x) => [x[0], x[1], x[3].slice(1)]); await open("{A2X}"); const w = ports(); await press("#ra-ok"); return [c, w, sent()[0]];''', s)
        self.assertIn([A2X, False, ["AmneziaWG — порт 443"]], got[0])
        self.assertEqual(got[1], [["awg", "Порт для AmneziaWG", "443", str(s42.P)], ["wg", "Порт для WireGuard", "", str(s42.W)]])
        before = self.st()
        body = {**got[2]}
        self.put(host=body.pop("host"), clients=body.pop("clients"), **body)        # открыл и нажал «Сохранить» — не меняется ничего
        self.assertEqual(self.st(), before)

    def test_another_protocols_client_at_the_same_address(self):
        """Окно основного адреса AmneziaWG шлёт и клиента WireGuard, у которого тот же адрес — дополнительный: он на нём и остаётся."""
        self.panel.store.mutate(lambda st: (st["settings"]["wg"].update(client_host=A2X, extra_hosts=[s42.A1]), st["chost"].update({self.KW: s42.A1})))
        self.put(host=s42.A1, main=True, clients=[self.KA, self.KB, self.KW])
        self.assertEqual(self.st()["chost"], {self.KW: s42.A1})

    def test_the_panels_own_address(self):
        """Окно адреса панели шлёт main: false, хотя среди дополнительных его нет: клиенту он ставится и снимается."""
        self.panel.store.mutate(lambda st: st["settings"].update(public_host=PANEL))
        host = lambda: self.panel.engine.srv.own_host(self.st(), self.KA, "awg")  # noqa: E731
        self.put(host=PANEL, main=False, clients=[self.KA])
        self.assertEqual(host(), PANEL)
        self.put(host=PANEL, main=False, clients=[])
        self.assertIsNone(host())

    def test_a_forwarder_that_became_the_main_address(self):
        """Пересыльщика выбрали «Входящим адресом сервера»: порты в его окне менять по-прежнему можно, а отметить пересылкой свой адрес — нет."""
        self.put(host=s42.RELAY, main=False, ports={"awg": 5000}, relay=True)
        self.panel.store.mutate(lambda st: st["settings"].update(client_host=s42.RELAY))
        self.put(host=s42.RELAY, main=False, ports={"awg": 5001}, relay=True)
        self.assertEqual(self.rec(s42.RELAY), {"awg": 5001, inaddr.RELAY: True})
        self.put(host=s42.RELAY, main=False, ports={"awg": ""}, relay=False)
        self.no("relay", "err.bad_value", host=s42.RELAY, main=False, ports={}, relay=True)


A2X = s42.A2
for _n in [n for n in dir(s42.ApiTest) if n.startswith("test_")]:
    setattr(RealStateTest, _n, None)            # только свои: остальные проверяет test_v127_s42


class ClientWindowTest(unittest.TestCase):
    """Р35: в окне клиента и в «Новом клиенте» адрес — сразу с портом."""
    OPTS = TEXT + 'const opts = (h) => { const d = document.createElement("div"); d.innerHTML = h; return $$("option", d).map((o) => [o.value, text(o), !!o.selected]); };\n'

    def opts(self, s, cur="", proto="awg"):
        return page(self.OPTS + f'return opts(hostSelect("x", {cur!r}, "{proto}"));', s)

    def test_ports(self):
        s = state(ports=BOTH)
        self.assertEqual([x[:2] for x in self.opts(s)[1:]], [[A2, f"{A2}:443"], [RL, f"{RL}:5000"]])
        self.assertEqual([x[1:] for x in self.opts(s, RL, "wg")[1:]], [[f"{A2}:8443", False], [f"{RL}:5001", True]])
        self.assertEqual([x[1] for x in self.opts(state(ports={A2: {"wg": 8443}}))[1:]], [A2, RL])      # порт другого протокола — не его

    def test_ipv6_in_brackets(self):
        self.assertEqual(self.opts(state(awg=(V6,), ports={V6: {"relay": True, "awg": 443}}))[1][1], f"[{V6}]:443")

    def test_the_same_address(self):
        """Тот же IP — вторым в списке, только когда порт у него свой."""
        one = lambda **kw: self.opts(state(awg=(A1,), wg=(A1,), on=("awg", "wg"), **kw))  # noqa: E731
        self.assertEqual([x[:2] for x in one(ports={A1: {"awg": 443}})[1:]], [[A1, f"{A1}:443"]])
        self.assertEqual((one(), one(ports={A1: {"wg": 443}})), ([], []))

    def test_picked_in_the_window(self):
        srv = 'if (u.startsWith("hosts/")) return { host: body.host }; ' + s32h_srv()
        got = page(TEXT + '''qrImage = () => ""; editClient("Ka", "connect", "Ka"); await wait(20); set("#c-host", "203.0.113.20"); await wait(20);
          return [text($("#c-host").options[1]), LOG.filter((x) => x[0] === "PUT")];''', state(ports=BOTH), srv=srv)
        self.assertEqual(got, [f"{A2}:443", [["PUT", "hosts/Ka", {"host": A2}]]])


def s32h_srv():
    import test_v127_s32h
    return test_v127_s32h.WindowTest.SRV


REV = "[Interface]\nPrivateKey = x\nListenPort = 51999\nAddress = 10.6.0.2/32\n\n[Peer]\nPublicKey = y\nAllowedIPs = 0.0.0.0/0\n"
OUT = "[Interface]\nPrivateKey = x\nAddress = 10.6.0.2/32\n\n[Peer]\nPublicKey = y\nEndpoint = 198.51.100.9:51820\nAllowedIPs = 0.0.0.0/0\n"
EXIT = TEXT + 'const call = () => $("#u-callf").hidden ? null : $$("#u-call option").map((o) => [o.value, text(o), !!o.selected]); const put = () => LOG.filter((x) => x[0] !== "GET").map((x) => x[2]);\n'


class ReverseExitTest(unittest.TestCase):
    """Р37: «Выходной сервер подключается к» — только у обратного выхода и когда адресов два и больше."""

    def go(self, code, s, conf=REV, **u):
        if s["upstreams"]:
            s["upstreams"][0].update({"listen_port": 51999 if conf == REV else None, "kind": "awg", "id": "u1", "iface": "awgr1", "refs": [], **u})
        srv = f'if (u.endsWith("/config")) return {{ config: {conf!r} }}; return {{}};'
        return page(EXIT + 'await editUpstream("u1"); await wait(5);\n' + code, s, srv=srv, tab="exits")

    def test_the_list(self):
        s = state(ports=BOTH)
        self.assertEqual(self.go("return call();", s), [["", f"{A1}:51999", True], [A2, f"{A2}:51999", False]])          # и без пересылки
        self.assertEqual(self.go("return call();", state(ports=BOTH), call=A2)[1], [A2, f"{A2}:51999", True])

    def test_nothing_to_choose(self):
        self.assertIsNone(self.go("return call();", state(awg=(), wg=())))
        self.assertIsNone(self.go("return call();", state(awg=(RL,), wg=(), ports={RL: {"relay": True}})))
        self.assertIsNone(self.go("return call();", state(awg=(A1,), wg=(), ports={A1: {"awg": 443}})))                  # тот же адрес — выбирать не из чего
        self.assertIsNone(self.go("return call();", state(), conf=OUT))
        self.assertEqual(self.go('await press("#u-save"); return "call" in put()[0];', state(awg=(), wg=())), False)

    def test_saved(self):
        self.assertEqual(self.go(f'set("#u-call", "{A2}"); await press("#u-save"); return put()[0].call;', state()), A2)
        self.assertEqual(self.go('set("#u-call", ""); await press("#u-save"); return put()[0].call;', state(), call=A2), "")
        self.assertEqual(self.go('await press("#u-save"); return put()[0];', state(), call=A2), {})          # не тронут — в запросе нет (Я4а.01)

    def test_the_port_follows_the_config_and_the_choice_stays(self):
        got = self.go(f'''set("#u-call", "{A2}"); const ta = $("#u-conf"); ta.value = ta.value.replace("51999", "52000"); ta.fire("input"); return call();''', state(awg=(A2,), wg=()))
        self.assertEqual(got, [["", f"{A1}:52000", False], [A2, f"{A2}:52000", True]])

    def test_an_address_of_a_switched_off_protocol(self):
        """Выбран адрес, который есть только у выключенного протокола: остаётся выбранным."""
        got = self.go('const c = call(); await press("#u-save"); return [c, put()[0]];', state(awg=(), wg=(A2,), on=("awg",)), call=A2)
        self.assertEqual(got, [[["", f"{A1}:51999", False], [A2, f"{A2}:51999", True]], {}])

    def test_a_new_exit(self):
        s = state()
        got = page(EXIT + f'''await editUpstream(null); const a = call(), ta = $("#u-conf"); ta.value = {REV!r}; ta.fire("input"); const b = call(); set("#u-call", "{A2}");
          $("#u-name").value = "Finland"; await press("#u-save"); return [a, b.length, put()[0].call];''', s, tab="exits")
        self.assertEqual(got, [None, 3, A2])


class ServerTabTest(unittest.TestCase):
    """Р36: под «Дополнительными входящими адресами» у пересылки — «пересылка», а не «проверяется…». Адрес — «работает» / «не работает»
    (владелец 2026-12-26)."""
    LINES = TEXT + '''SRV = { extra_hosts: ["203.0.113.20", "198.51.100.77"], wg: { extra_hosts: ["203.0.113.20"] } }; srvProto = PROTO; const d = document.createElement("div"); d.innerHTML = addrStatusHtml("in"); return $$(".addr-st", d).map(text);'''

    def line(self, s, proto="awg"):
        return page(self.LINES.replace("PROTO", json.dumps(proto)), s, tab="server")[0]

    def test_works_or_not(self):
        gone = {"$t": "addr.gone", "p": {}}
        for x, want in (({"state": "ok", "ours": False}, "✓ {} — работает"), ({"state": "ok", "ours": True}, "✓ {} — работает"),
                        ({"state": "failed", "error": gone}, "✕ {} — не работает: адреса больше нет в системе сервера"),
                        ({"state": "bad"}, "✕ {} — не работает"),                       # причины нет после перезапуска панели
                        ({"state": "checking"}, "… {} — проверяется…")):
            self.assertEqual(self.line(state(known=[{"ip": A2, **x}])), want.format(A2), x)

    def test_its_port_is_not_open(self):
        """Порт адреса не открыт — вместо зелёного «работает» красная строка о порте; о порте другого протокола эта вкладка не говорит."""
        s = state(ports={A2: {"awg": 443, "wg": 8443, "err": {"awg": "nft: Operation not supported"}}})
        self.assertEqual(self.line(s), f"✕ {A2} — Порт 443 не открыт: nft: Operation not supported")
        self.assertEqual(self.line(s, "wg"), f"✓ {A2} — работает")
        s["addrs"]["in"] = [{"ip": A2, "state": "bad"}]
        self.assertEqual(self.line(s), f"✕ {A2} — не работает")

    def test_forwarding(self):
        s = state(awg=(A2, "198.51.100.77"), ports={"198.51.100.77": {"relay": True}})
        got = page(TEXT + f'''SRV = {{ extra_hosts: ["{A2}", "198.51.100.77"] }}; srvProto = "awg"; const d = document.createElement("div"); d.innerHTML = addrStatusHtml("in"); return $$(".addr-st", d).map(text);''', s, tab="server")
        self.assertEqual(got, [f"✓ {A2} — работает", "• 198.51.100.77 — пересылка"])


if __name__ == "__main__":
    unittest.main()

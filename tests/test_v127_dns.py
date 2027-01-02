"""1.27.0, #65: DNS на сервере у клиента с «По умолчанию — Блокировать». Имена ищутся тем путём, которым правила клиента
вели бы трафик к самим серверам DNS; если и там блок — с самого сервера («Напрямую»). Временный блок (выход подключается
или лежит, его резерв «Блокировать») — отказ, как раньше. Не разрешено ничего — тоже отказ (этап 3.2, часть 7). Каждый тест краснеет на коде до исправления (2d46a6d) или на
сломанной защите — проверено ломкой."""
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)

from app import config, lists, nftgen, system  # noqa: E402
from app.engine import Engine  # noqa: E402

# сети списков по адресам; yt — список доменов: правила по доменам к адресу сервера DNS отношения не имеют, даже если бы
# поддельный Matcher нашёл в нём адрес (так тест видит, что такие правила пропускаются, а не просто не совпали)
NETS = {"ru": ["77.88.8.0/24", "5.255.255.0/24"], "cf": ["1.1.1.0/24", "1.0.0.0/24"], "g": ["8.8.8.0/24"],
        "q": ["9.9.9.0/24"], "yt": ["1.1.1.0/24"]}
DIRECT = {"mark": 0, "tcp": False}
PK, IP = "a" * 43 + "=", "10.8.1.5"


class FakeMatcher:
    """Как lists.Matcher.contains: сеть списка, в которую входит адрес, или None."""

    def contains(self, lid, ip):
        import ipaddress
        a = ipaddress.IPv4Address(ip)
        return next((n for n in NETS.get(lid, ()) if a in ipaddress.IPv4Network(n)), None)


def ups():
    return [{"id": "de", "num": 1, "name": "Germany", "fallback": "block"},
            {"id": "nl", "num": 2, "name": "Netherlands", "fallback": "direct"},
            {"id": "sx", "num": 3, "name": "Proxy", "fallback": "block"}]


def state(default="block", rules=(), servers=("1.1.1.1", "1.0.0.1"), clients=None, settings=None, balance=None):
    st = {"settings": {"client_dns": list(servers), **(settings or {})},
          "routing": {"default": default, "rules": [
              {"id": f"r{i}", "enabled": True, "comment": "", **r} for i, r in enumerate(rules)]},
          "clients": clients or {}, "upstreams": ups(),
          "lists": [{"id": k, "kind": "domains" if k == "yt" else "networks"} for k in NETS]}
    if balance:
        st["routing"]["balance"] = balance
    return st


def engine(healthy=("de", "nl", "sx"), connecting=(), clients=()):
    """Engine без __init__: выходы de, nl (AmneziaWG) и sx (SOCKS5) запущены; здоровые — healthy, только что
    запущенные — connecting, остальные лежат."""
    e = Engine.__new__(Engine)
    e.rt = {u["id"]: mock.Mock(num=u["num"]) for u in ups()}
    e.health = {**{u: {"healthy": True} for u in healthy}, **{u: {"state": "connecting"} for u in connecting},
                **{u["id"]: {"healthy": False, "state": "down"} for u in ups()
                   if u["id"] not in healthy and u["id"] not in connecting}}
    e.parsed = lambda u: mock.Mock(kind="socks5" if u["id"] == "sx" else "awg")
    e.clients = [{"public_key": pk, "ip": ip} for pk, ip in clients]
    e.matcher = FakeMatcher()
    e.traffic = mock.Mock()
    e.traffic.out_used.return_value = 0
    e.traffic.rule_used.return_value = 0
    e.bal, e.bal_new, e.bal_nums = {}, None, set()
    return e


def mark(n):
    return {"mark": nftgen.mark_for(n), "tcp": False}


def each(*legs):
    """Путь у каждого сервера (этап 2.3, часть 2в): legs — (сервер, путь); путь клиента — путь первого и "each"."""
    return {**legs[0][1], "each": [[ip, p["mark"], p["tcp"]] for ip, p in legs]}


class Base(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(config, "DRY_RUN", False)    # в демо любой выход «запущен»
        p.start()
        self.addCleanup(p.stop)

    def routes(self, st, e=None):
        return (e or engine()).dns_routes(st)


class BlockDefaultTest(Base):
    """«По умолчанию — Блокировать» по настройкам: путь — как правила вели бы трафик к серверам DNS."""

    def test_no_rules_refused(self):
        # не разрешено ничего — имена незачем: отказ, а не «Напрямую» (владелец 2026-12-24 08:14)
        self.assertIsNone(self.routes(state())[0])

    def test_nothing_allowed_refused(self):
        # правила есть, но все — «Блокировать» или не действуют (выключено, без списков): то же
        for rules in ([{"lists": ["cf"], "outbound": "block"}, {"lists": ["yt"], "outbound": "block"}],
                      [{"lists": ["ru"], "outbound": "direct", "enabled": False}], [{"lists": [], "outbound": "direct"}]):
            self.assertIsNone(self.routes(state(rules=rules))[0], rules)

    def test_one_rule_that_allows_is_enough(self):
        # разрешает — по настройке, а не по тому, что работает сейчас: выход лежит, балансировка без выходов, лимит кончился,
        # список сайтов (по нему сервер DNS не выбирается) — имена ищутся, как решено в #65
        for r in ({"lists": ["ru"], "outbound": "direct"}, {"lists": ["ru"], "outbound": "up:sx"}, {"lists": ["yt"], "outbound": "direct"},
                  {"lists": ["ru"], "outbound": "block", "balance": ["de", "nl"]},
                  {"lists": ["ru"], "outbound": "up:de", "quota": 1, "quota_action": "block"}):
            e = engine(healthy=())
            e.traffic.rule_used.return_value = 11
            self.assertEqual(self.routes(state(rules=[{"lists": ["cf"], "outbound": "block"}, r]), e)[0], DIRECT, r)

    def test_private_server_asked_even_then(self):
        # сервер DNS в домашней сети — туда клиенту можно при любых правилах; следующий, в интернете, не спрашивается
        self.assertEqual(self.routes(state(servers=("10.0.0.53",)))[0], DIRECT)
        self.assertEqual(self.routes(state(servers=("10.0.0.53", "1.1.1.1")))[0], each(("10.0.0.53", DIRECT)))

    def test_country_rule_direct(self):
        # правило «Напрямую» для своей страны по адресам (1.1.1.1 в него не входит) — имена с сервера
        st = state(rules=[{"lists": ["ru"], "outbound": "direct"}])
        self.assertEqual(self.routes(st)[0], DIRECT)

    def test_rule_through_exit(self):
        # к серверу DNS правило ведёт через выход — имена через выход (с меткой выхода)
        st = state(rules=[{"lists": ["cf"], "outbound": "up:de"}])
        self.assertEqual(self.routes(st)[0], mark(1))

    def test_socks_rule_over_tcp(self):
        st = state(rules=[{"lists": ["cf"], "outbound": "up:sx"}])
        self.assertEqual(self.routes(st)[0], {"mark": nftgen.mark_for(3), "tcp": True})

    def test_block_rule_then_next_server(self):
        # первый сервер — правило «Блокировать», второй — через выход: спрашивается только второй, путём своего правила
        # (до части 2в этапа 2.3 тем же путём спрашивался и первый)
        st = state(rules=[{"lists": ["cf"], "outbound": "block"}, {"lists": ["g"], "outbound": "up:nl"}],
                   servers=("1.1.1.1", "8.8.8.8"))
        self.assertEqual(self.routes(st)[0], each(("8.8.8.8", mark(2))))

    def test_first_server_with_a_path_wins(self):
        # первый сервер без правила (блок), второй — через выход: путь второго, не «Напрямую»; первый не спрашивается
        st = state(rules=[{"lists": ["g"], "outbound": "up:de"}], servers=("1.1.1.1", "8.8.8.8"))
        self.assertEqual(self.routes(st)[0], each(("8.8.8.8", mark(1))))

    def test_all_servers_blocked_direct(self):
        # к серверам DNS — блок, но сайты своей страны разрешены: без имён они не открылись бы (#65)
        st = state(rules=[{"lists": ["cf"], "outbound": "block"}, {"lists": ["ru"], "outbound": "direct"}])
        self.assertEqual(self.routes(st)[0], DIRECT)

    def test_domain_rule_ignored(self):
        # правило по доменам к адресу сервера DNS не относится (у сервера нет имени)
        st = state(rules=[{"lists": ["yt"], "outbound": "up:de"}])
        self.assertEqual(self.routes(st)[0], DIRECT)

    def test_private_server_direct(self):
        # сервер DNS в частной сети — с сервера при любых правилах, как трафик клиента туда (LOCAL_NETS)
        # (часть 2в: только он — с сервера, следующий — путём своего правила)
        st = state(rules=[{"lists": ["cf"], "outbound": "up:de"}], servers=("10.0.0.53", "1.1.1.1"))
        self.assertEqual(self.routes(st)[0], each(("10.0.0.53", DIRECT), ("1.1.1.1", mark(1))))

    def test_cloud_address_skipped(self):
        # служебный адрес облака клиентам закрыт всегда — как блок: не спрашивается ни одним путём, следующий сервер
        st = state(rules=[{"lists": ["cf"], "outbound": "up:de"}], servers=("169.254.169.254", "1.1.1.1"))
        self.assertEqual(self.routes(st)[0], each(("1.1.1.1", mark(1))))

    def test_direct_from_main_address(self):
        # «Напрямую» — с основного исходящего адреса, как трафик «Напрямую»
        st = state(settings={"out_hosts": ["198.51.100.7"], "out_main": "198.51.100.7"}, rules=[{"lists": ["q"], "outbound": "direct"}])
        e = engine()
        e._addr_live = {3: {"ip": "198.51.100.7"}}
        e.addr_state = lambda ip: "ok"
        self.assertEqual(self.routes(st, e)[0], {"mark": nftgen.addr_mark(3), "tcp": False})

    def test_main_address_down_refused(self):
        # основной исходящий адрес не работает — «Напрямую» в блоке (временно): отказ, а не адрес системы
        st = state(settings={"out_hosts": ["198.51.100.7"], "out_main": "198.51.100.7"}, rules=[{"lists": ["q"], "outbound": "direct"}])
        e = engine()
        e._addr_live = {3: {"ip": "198.51.100.7"}}
        e.addr_state = lambda ip: "failed"
        self.assertIsNone(self.routes(st, e)[0])


class TemporaryBlockTest(Base):
    """Временный блок — отказ (REFUSED), как раньше: имена не уходят мимо выхода. Правило «своя страна — Напрямую» есть везде: без
    него отказывает другая проверка («не разрешено ничего»), и эту можно сломать незаметно (Я13б.15)."""
    RU = [{"lists": ["ru"], "outbound": "direct"}]

    def test_default_exit_connecting(self):
        st = state(default="up:de", rules=self.RU)
        self.assertIsNone(self.routes(st, engine(healthy=(), connecting=("de",)))[0])

    def test_default_exit_down_fallback_block(self):
        st = state(default="up:de", rules=self.RU)
        self.assertIsNone(self.routes(st, engine(healthy=("nl",)))[0])

    def test_default_exit_down_fallback_direct(self):
        # резерв выхода «Напрямую» — как и трафик (так было и до 1.27.0)
        st = state(default="up:nl")
        self.assertEqual(self.routes(st, engine(healthy=("de",)))[0], DIRECT)

    def test_default_exit_not_running(self):
        st = state(default="up:de", rules=self.RU)
        e = engine()
        e.rt = {}
        self.assertIsNone(self.routes(st, e)[0])

    def test_rule_exit_connecting(self):
        # к серверу DNS правило ведёт через выход, который подключается: отказ, а не следующий сервер или «Напрямую»
        st = state(rules=[{"lists": ["cf"], "outbound": "up:de"}, {"lists": ["g"], "outbound": "direct"}],
                   servers=("1.1.1.1", "8.8.8.8"))
        self.assertIsNone(self.routes(st, engine(healthy=("nl",), connecting=("de",)))[0])

    def test_rule_exit_down_fallback_block(self):
        st = state(rules=[{"lists": ["cf"], "outbound": "up:de"}])
        self.assertIsNone(self.routes(st, engine(healthy=("nl",)))[0])

    def test_rule_quota_block(self):
        # месячный лимит правила исчерпан, его трафик — «Блокировать» до нового месяца: временно — отказ
        st = state(rules=[{"lists": ["cf"], "outbound": "up:de", "quota": 10, "quota_action": "block"}])
        e = engine()
        e.traffic.rule_used.return_value = 11
        self.assertIsNone(self.routes(st, e)[0])

    def test_balance_all_down(self):
        # «По умолчанию» — балансировка: «Если все выходы недоступны» — «Блокировать» — это временный блок
        st = state(default="block", balance={"on": True}, rules=self.RU)
        self.assertIsNone(self.routes(st, engine(healthy=()))[0])


class ClientPolicyTest(Base):
    """Путь — из политики клиента (policy_for): свой «По умолчанию» и свои правила."""

    def test_own_block_default(self):
        st = state(default="up:de", clients={PK: {"outbound": "block"}})
        default, routes = self.routes(st, engine(clients=[(PK, IP)]))
        self.assertEqual(default, mark(1))
        self.assertEqual(routes, {IP: None})            # и отказ — ключом в путях: без ключа клиент шёл бы общим путём

    def test_own_rules(self):
        st = state(default="block", clients={PK: {"rules_mode": "custom", "rules": [
            {"id": "c1", "lists": ["cf"], "outbound": "up:nl", "enabled": True}]}})
        default, routes = self.routes(st, engine(clients=[(PK, IP)]))
        self.assertIsNone(default)                      # у общей политики правил нет — отказ, у клиента — его путь
        self.assertEqual(routes, {IP: mark(2)})

    def test_general_rules_not_for_own(self):
        # общее правило к серверу DNS не действует у клиента со своими правилами
        st = state(default="block", rules=[{"lists": ["cf"], "outbound": "up:de"}],
                   clients={PK: {"rules_mode": "custom", "rules": []}})
        default, routes = self.routes(st, engine(clients=[(PK, IP)]))
        self.assertEqual(default, mark(1))
        self.assertEqual(routes, {IP: None})


class RouteCheckTest(Base):
    """«Проверка маршрута» ищет имя тем же путём, что DNS на сервере (dns_path), — и у «Блокировать»."""

    def check(self, st, e):
        e.store = mock.Mock(snapshot=lambda: st)
        e.target = mock.Mock(exists=True, pid=7)
        with mock.patch.object(Engine, "dns_via_mark", return_value=["203.0.113.9"]) as via:
            got = e.resolve_name(None, "example.com")
        return got, via.call_args[0][1]

    def test_block_default_resolves(self):
        got, m = self.check(state(rules=[{"lists": ["ru"], "outbound": "direct"}]), engine())
        self.assertEqual((got, m), (("203.0.113.9", "direct"), 0))

    def test_block_default_via_rule_exit(self):
        got, m = self.check(state(rules=[{"lists": ["cf"], "outbound": "up:nl"}]), engine())
        self.assertEqual((got, m), (("203.0.113.9", "up:nl"), nftgen.mark_for(2)))

    def test_nothing_allowed_has_no_path(self):
        # не разрешено ничего — имя клиента не ищется ни одним путём (адрес для проверки панель возьмёт сама, своим запросом)
        e = engine()
        e.store, e.target = mock.Mock(snapshot=lambda: state()), mock.Mock(exists=True, pid=7)
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(Engine, "dns_via_mark") as via:
            with self.assertRaises(system.SysError):
                e.resolve_name(None, "example.com")
        via.assert_not_called()

    def test_temporary_block_has_no_path(self):
        for st in (state(default="up:de", rules=TemporaryBlockTest.RU),
                   state(default="block", balance={"on": True}, rules=TemporaryBlockTest.RU)):
            e = engine(healthy=(), connecting=("de",))
            e.store = mock.Mock(snapshot=lambda st=st: st)
            e.target = mock.Mock(exists=True, pid=7)
            with mock.patch.object(Engine, "dns_via_mark") as via, mock.patch.object(config, "DRY_RUN", False), \
                    self.assertRaises(system.SysError):
                e.resolve_name(None, "example.com")
            via.assert_not_called()


class PerServerTest(Base):
    """Путь у каждого сервера DNS (дорогой вариант #65, этап 2.3, часть 2в): каждый сервер — путём, которым правила вели бы
    к нему трафик клиента; серверы, трафик к которым правила блокируют, не спрашиваются; временный блок — отказ дальше."""

    RU_G = [{"lists": ["ru"], "outbound": "direct"}, {"lists": ["g"], "outbound": "up:de"}]

    def test_two_servers_two_paths(self):
        # Россия — «Напрямую», 8.8.8.8 — через выход: каждый своим (раньше оба — путём первого)
        st = state(rules=self.RU_G, servers=("77.88.8.8", "8.8.8.8"))
        self.assertEqual(self.routes(st)[0], each(("77.88.8.8", DIRECT), ("8.8.8.8", mark(1))))

    def test_order_kept(self):
        # порядок — как в «Серверах DNS»: 8.8.8.8 первым — через выход, 77.88.8.8 после него — напрямую (раньше — через выход)
        st = state(rules=self.RU_G, servers=("8.8.8.8", "77.88.8.8"))
        self.assertEqual(self.routes(st)[0], each(("8.8.8.8", mark(1)), ("77.88.8.8", DIRECT)))

    def test_socks_leg_over_tcp(self):
        st = state(rules=[{"lists": ["ru"], "outbound": "direct"}, {"lists": ["g"], "outbound": "up:sx"}],
                   servers=("77.88.8.8", "8.8.8.8"))
        self.assertEqual(self.routes(st)[0], each(("77.88.8.8", DIRECT),
                                                  ("8.8.8.8", {"mark": nftgen.mark_for(3), "tcp": True})))

    def test_temporary_block_ends_the_list(self):
        # 8.8.8.8 — через выход, который подключается: после 77.88.8.8 дальше никого (9.9.9.9 — не спрашивается)
        st = state(rules=[*self.RU_G, {"lists": ["q"], "outbound": "up:nl"}],
                   servers=("77.88.8.8", "8.8.8.8", "9.9.9.9"))
        got = self.routes(st, engine(healthy=("nl", "sx"), connecting=("de",)))[0]
        self.assertEqual(got, each(("77.88.8.8", DIRECT)))

    def test_temporary_block_first_refuses(self):
        st = state(rules=self.RU_G, servers=("8.8.8.8", "77.88.8.8"))
        self.assertIsNone(self.routes(st, engine(healthy=("nl", "sx"), connecting=("de",)))[0])

    def test_blocked_servers_not_asked(self):
        # 1.1.1.1 без правила — «По умолчанию» блок: его нет в списке, хотя он первый
        st = state(rules=self.RU_G, servers=("1.1.1.1", "77.88.8.8", "8.8.8.8"))
        self.assertEqual(self.routes(st)[0], each(("77.88.8.8", DIRECT), ("8.8.8.8", mark(1))))

    def test_same_path_for_all_is_one_path(self):
        # все серверы одним путём — просто путь, как у остальных клиентов (тот же ключ кэша в dnsproxy.py)
        st = state(rules=[{"lists": ["ru", "g"], "outbound": "up:nl"}], servers=("77.88.8.8", "8.8.8.8"))
        self.assertEqual(self.routes(st)[0], mark(2))

    def test_all_blocked_direct_for_all(self):
        # все в блоке — все «Напрямую» (#65, как было): один путь, без each
        st = state(rules=[{"lists": ["q"], "outbound": "up:de"}], servers=("77.88.8.8", "8.8.8.8"))
        self.assertEqual(self.routes(st)[0], DIRECT)

    def test_address_direct_leg(self):
        # «Напрямую — адрес» у правила к серверу: метка адреса у этого сервера
        st = state(rules=[{"lists": ["ru"], "outbound": "direct@198.51.100.7"}, {"lists": ["g"], "outbound": "up:de"}],
                   servers=("77.88.8.8", "8.8.8.8"), settings={"out_hosts": ["198.51.100.7"]})
        e = engine()
        e._addr_live = {3: {"ip": "198.51.100.7"}}
        e.addr_state = lambda ip: "ok"
        self.assertEqual(self.routes(st, e)[0], each(("77.88.8.8", {"mark": nftgen.addr_mark(3), "tcp": False}),
                                                     ("8.8.8.8", mark(1))))

    def test_exit_default_ignores_rules(self):
        # клиент с выходом «По умолчанию» — все серверы его выходом, правила по адресам к серверам DNS ни при чём: имена и
        # ответы CDN — из страны выхода (README, «правила по адресам на DNS не влияют»)
        st = state(default="up:de", rules=self.RU_G, servers=("77.88.8.8", "8.8.8.8"))
        self.assertEqual(self.routes(st)[0], mark(1))

    def test_per_client(self):
        # свои правила клиента — свои пути у его серверов
        st = state(default="up:de", clients={PK: {"outbound": "block", "rules_mode": "custom", "rules": [
            {"id": "c1", "lists": ["ru"], "outbound": "direct", "enabled": True},
            {"id": "c2", "lists": ["g"], "outbound": "up:nl", "enabled": True}]}}, servers=("8.8.8.8", "77.88.8.8"))
        default, routes = self.routes(st, engine(clients=[(PK, IP)]))
        self.assertEqual(default, mark(1))
        self.assertEqual(routes, {IP: each(("8.8.8.8", mark(2)), ("77.88.8.8", DIRECT))})

    def test_json(self):
        # путь уходит в dns.json программы — только JSON
        import json
        st = state(rules=self.RU_G, servers=("77.88.8.8", "8.8.8.8"))
        r = self.routes(st)[0]
        self.assertEqual(json.loads(json.dumps(r)), r)


class RouteCheckPerServerTest(RouteCheckTest):
    """«Проверка маршрута» — тем же путём, что DNS на сервере: путь первого сервера, не дал адреса — путь следующего."""

    def test_next_path_when_first_gives_nothing(self):
        st = state(rules=PerServerTest.RU_G, servers=("8.8.8.8", "77.88.8.8"))
        e = engine()
        e.store = mock.Mock(snapshot=lambda: st)
        e.target = mock.Mock(exists=True, pid=7)
        marks = []

        def via(t, m, host):
            marks.append(m)
            return [] if m else ["203.0.113.9"]
        with mock.patch.object(Engine, "dns_via_mark", side_effect=via):
            got = e.resolve_name(None, "example.com")
        self.assertEqual(got, ("203.0.113.9", "direct"))
        self.assertEqual(marks, [nftgen.mark_for(1), 0])

    def test_first_path_answers(self):
        got, m = self.check(state(rules=PerServerTest.RU_G, servers=("8.8.8.8", "77.88.8.8")), engine())
        self.assertEqual((got, m), (("203.0.113.9", "up:de"), nftgen.mark_for(1)))

    def test_temporary_block_stops(self):
        # 8.8.8.8 — через подключающийся выход: дальше путей нет, отказ — резолвер панели (вызывающий)
        from app import system
        e = engine(healthy=("nl", "sx"), connecting=("de",))
        e.store = mock.Mock(snapshot=lambda: state(rules=PerServerTest.RU_G, servers=("77.88.8.8", "8.8.8.8")))
        e.target = mock.Mock(exists=True, pid=7)
        with mock.patch.object(Engine, "dns_via_mark", return_value=[]) as via, self.assertRaises(system.SysError):
            e.resolve_name(None, "example.com")
        self.assertEqual([c[0][1] for c in via.call_args_list], [0])


class MatcherForgetTest(unittest.TestCase):
    """Matcher зовут и проход, и «Проверка маршрута»: удалённый список могут забыть два потока сразу — без KeyError."""

    def test_forgotten_twice(self):
        class Racy(dict):
            def __iter__(self):                 # другой поток уже забыл «gone», а этот ещё видел его в списке
                return iter(["gone", *dict.__iter__(self)])
        m = lists.Matcher()
        m._cache = Racy()
        self.assertIsNone(m.contains("nothing-here", "1.1.1.1"))


if __name__ == "__main__":
    unittest.main()

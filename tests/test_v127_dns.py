"""1.27.0, #65: DNS на сервере у клиента с «По умолчанию — Блокировать». Имена ищутся тем путём, которым правила клиента
вели бы трафик к самим серверам DNS; если и там блок — с самого сервера («Напрямую»). Временный блок (выход подключается
или лежит, его резерв «Блокировать») — отказ, как раньше. Каждый тест краснеет на коде до исправления (2d46a6d) или на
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

from app import config, lists, nftgen  # noqa: E402
from app.engine import Engine  # noqa: E402

# сети списков по адресам; yt — список доменов: правила по доменам к адресу сервера DNS отношения не имеют, даже если бы
# поддельный Matcher нашёл в нём адрес (так тест видит, что такие правила пропускаются, а не просто не совпали)
NETS = {"ru": ["77.88.8.0/24", "5.255.255.0/24"], "cf": ["1.1.1.0/24"], "g": ["8.8.8.0/24"], "q": ["9.9.9.0/24"],
        "yt": ["1.1.1.0/24"]}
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


class Base(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(config, "DRY_RUN", False)    # в демо любой выход «запущен»
        p.start()
        self.addCleanup(p.stop)

    def routes(self, st, e=None):
        return (e or engine()).dns_routes(st)


class BlockDefaultTest(Base):
    """«По умолчанию — Блокировать» по настройкам: путь — как правила вели бы трафик к серверам DNS."""

    def test_no_rules_direct(self):
        # #65 как было у автора: правил к серверам DNS нет — с самого сервера, а не отказ во всех именах
        self.assertEqual(self.routes(state())[0], DIRECT)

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
        # первый сервер — правило «Блокировать», второй — через выход: путь второго
        st = state(rules=[{"lists": ["cf"], "outbound": "block"}, {"lists": ["g"], "outbound": "up:nl"}],
                   servers=("1.1.1.1", "8.8.8.8"))
        self.assertEqual(self.routes(st)[0], mark(2))

    def test_first_server_with_a_path_wins(self):
        # первый сервер без правила (блок), второй — через выход: путь второго, не «Напрямую»
        st = state(rules=[{"lists": ["g"], "outbound": "up:de"}], servers=("1.1.1.1", "8.8.8.8"))
        self.assertEqual(self.routes(st)[0], mark(1))

    def test_all_servers_blocked_direct(self):
        st = state(rules=[{"lists": ["cf"], "outbound": "block"}])
        self.assertEqual(self.routes(st)[0], DIRECT)

    def test_domain_rule_ignored(self):
        # правило по доменам к адресу сервера DNS не относится (у сервера нет имени)
        st = state(rules=[{"lists": ["yt"], "outbound": "up:de"}])
        self.assertEqual(self.routes(st)[0], DIRECT)

    def test_private_server_direct(self):
        # сервер DNS в частной сети — с сервера при любых правилах, как трафик клиента туда (LOCAL_NETS)
        st = state(rules=[{"lists": ["cf"], "outbound": "up:de"}], servers=("10.0.0.53", "1.1.1.1"))
        self.assertEqual(self.routes(st)[0], DIRECT)

    def test_cloud_address_skipped(self):
        # служебный адрес облака клиентам закрыт всегда — как блок, следующий сервер
        st = state(rules=[{"lists": ["cf"], "outbound": "up:de"}], servers=("169.254.169.254", "1.1.1.1"))
        self.assertEqual(self.routes(st)[0], mark(1))

    def test_direct_from_main_address(self):
        # «Напрямую» — с основного исходящего адреса, как трафик «Напрямую»
        st = state(settings={"out_hosts": ["198.51.100.7"], "out_main": "198.51.100.7"})
        e = engine()
        e._addr_live = {3: {"ip": "198.51.100.7"}}
        e.addr_state = lambda ip: "ok"
        self.assertEqual(self.routes(st, e)[0], {"mark": nftgen.addr_mark(3), "tcp": False})

    def test_main_address_down_refused(self):
        # основной исходящий адрес не работает — «Напрямую» в блоке (временно): отказ, а не адрес системы
        st = state(settings={"out_hosts": ["198.51.100.7"], "out_main": "198.51.100.7"})
        e = engine()
        e._addr_live = {3: {"ip": "198.51.100.7"}}
        e.addr_state = lambda ip: "failed"
        self.assertIsNone(self.routes(st, e)[0])


class TemporaryBlockTest(Base):
    """Временный блок — отказ (REFUSED), как раньше: имена не уходят мимо выхода."""

    def test_default_exit_connecting(self):
        st = state(default="up:de")
        self.assertIsNone(self.routes(st, engine(healthy=(), connecting=("de",)))[0])

    def test_default_exit_down_fallback_block(self):
        st = state(default="up:de")
        self.assertIsNone(self.routes(st, engine(healthy=("nl",)))[0])

    def test_default_exit_down_fallback_direct(self):
        # резерв выхода «Напрямую» — как и трафик (так было и до 1.27.0)
        st = state(default="up:nl")
        self.assertEqual(self.routes(st, engine(healthy=("de",)))[0], DIRECT)

    def test_default_exit_not_running(self):
        st = state(default="up:de")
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
        st = state(default="block", balance={"on": True})
        self.assertIsNone(self.routes(st, engine(healthy=()))[0])


class ClientPolicyTest(Base):
    """Путь — из политики клиента (policy_for): свой «По умолчанию» и свои правила."""

    def test_own_block_default(self):
        st = state(default="up:de", clients={PK: {"outbound": "block"}})
        default, routes = self.routes(st, engine(clients=[(PK, IP)]))
        self.assertEqual(default, mark(1))
        self.assertEqual(routes, {IP: DIRECT})

    def test_own_rules(self):
        st = state(default="block", clients={PK: {"rules_mode": "custom", "rules": [
            {"id": "c1", "lists": ["cf"], "outbound": "up:nl", "enabled": True}]}})
        default, routes = self.routes(st, engine(clients=[(PK, IP)]))
        self.assertEqual(default, DIRECT)
        self.assertEqual(routes, {IP: mark(2)})

    def test_general_rules_not_for_own(self):
        # общее правило к серверу DNS не действует у клиента со своими правилами
        st = state(default="block", rules=[{"lists": ["cf"], "outbound": "up:de"}],
                   clients={PK: {"rules_mode": "custom", "rules": []}})
        default, routes = self.routes(st, engine(clients=[(PK, IP)]))
        self.assertEqual(default, mark(1))
        self.assertEqual(routes, {IP: DIRECT})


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

    def test_temporary_block_has_no_path(self):
        from app import system
        e = engine(healthy=(), connecting=("de",))
        e.store = mock.Mock(snapshot=lambda: state(default="up:de"))
        e.target = mock.Mock(exists=True, pid=7)
        with mock.patch.object(Engine, "dns_via_mark") as via, self.assertRaises(system.SysError):
            e.resolve_name(None, "example.com")
        via.assert_not_called()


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

"""1.27.0, этап 3.1, часть 2 — «По умолчанию», правила и «Напрямую» по протоколам (Р14, Р15, Р16, Р17, С15, Ч2б.03; решения
владельца 2026-12-19): своя запись «По умолчанию» и балансировка у протокола, нет записи — туда же, куда AmneziaWG; общее правило
«только для …»; клиент, которого панель ещё не знает, — по политике своего протокола (nftables, посредник, DNS на сервере);
«Напрямую» — с основного адреса протокола клиента; откат на 1.26.0: правило не для AmneziaWG записано выключенным. Без своих
записей правила и настройки программ — байт в байт прежние. Каждая защита проверена ломкой (скрипт вне репозитория).
python3 -m unittest tests.test_v127_s31b"""
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import awgserver, balance, checks, config, dnsproxy, domains, lists, nftgen, panel, protos, sniproxy, srcaddr, system, traffic, users  # noqa: E402,E501
from app.api import addrs as api_addrs, backup, exits as api_exits, routing as api_routing, state as api_state, telegram as api_tg  # noqa: E402,E501
from app.engine import dns as dns_mod, sni as sni_mod  # noqa: E402
from app.engine import tunnels as tun_mod  # noqa: E402
from app.store import Store  # noqa: E402
from app.web import HTTPError  # noqa: E402
from tests.seed import legacy_lists  # noqa: E402

import test_v127_dnsaddr as da  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_socks9 as s9  # noqa: E402

ALL = ("awg", "wg", "socks")
NETS = {"awg": "10.8.1.0/24", "wg": "10.8.2.0/24", "socks": "10.8.3.0/24"}
IPS = {"a5": "10.8.1.5", "a6": "10.8.1.6", "w5": "10.8.2.5", "w6": "10.8.2.6", "s5": "10.8.3.5"}
PROTO = {"a": "awg", "w": "wg", "s": "socks"}
UPS = [{"id": f"u{n}", "num": n, "name": f"x{n}", "enabled": True, "config": f"conf-{n}", "fallback": "block"} for n in (1, 2, 3)]
M = nftgen.mark_for
A1, A2 = "198.51.100.7", "198.51.100.8"


class Req:
    def __init__(self, body):
        self.body = body

    def json(self, *a):
        return self.body


def rule(rid, lid, out, *ps, **kw):
    return {"id": rid, "lists": [lid], "outbound": out, "enabled": True, **({"protos": list(ps)} if ps else {}), **kw}


def state(default="direct", wg=None, socks=None, rules=(), clients=None, on=ALL, bal=None, **settings):
    """Состояние: «По умолчанию» AmneziaWG и (wg, socks) — своя запись протокола: выход или (выход, балансировка)."""
    st = tr.st(panel_dns=True, panel_dns_enc="dot", client_dns=["1.1.1.1", "8.8.8.8"], **copy.deepcopy(settings))
    st["settings"].setdefault("wg", {})["on"] = "wg" in on
    st["settings"].setdefault("socks", {})["on"] = "socks" in on
    st["settings"]["awg_on"] = "awg" in on
    st.update(upstreams=copy.deepcopy(UPS), lists=[{"id": x, "kind": "domains"} for x in ("d1", "d2")] +
              [{"id": x, "kind": "cidrs"} for x in ("n1", "n2")], clients=copy.deepcopy(clients or {}),
              routing={"rules": copy.deepcopy(list(rules)), "default": default, **({"balance": bal} if bal else {})})
    for p, v in (("wg", wg), ("socks", socks)):
        if v is not None:
            protos.set_route(st, p, *(v if isinstance(v, tuple) else (v,)))
    return st


def engine(ks=tuple(IPS), down=()):
    """Настоящий Engine без цели: клиенты ks (буква — протокол), три рабочих выхода (down — лежат)."""
    e = tr.eng()
    e._input_rule = mock.Mock()
    e.health = {u["id"]: {"healthy": u["id"] not in down, "state": "stale" if u["id"] in down else "up"} for u in UPS}
    e.rt = {u["id"]: mock.Mock(num=u["num"]) for u in UPS}
    e.over_quota = lambda u: False
    e.parsed = lambda u: mock.Mock(kind="awg", address="10.0.0.2", mtu=1420, endpoint="198.51.100.9:51820")
    e.balancer = balance.Balancer()
    e.bal, e.bal_new, e.bal_nums, e._addr_live, e._labels = {}, None, set(), {}, True
    e.clients = [{"public_key": k, "ip": IPS[k], "name": k, "proto": PROTO[k[0]]} for k in ks]
    e.target = e.sni_state = None
    e.traffic = mock.Mock(take_recent_rules=lambda: {})
    e.matcher = mock.Mock(contains=lambda lid, ip: "1.1.1.0/24" if lid == "n1" and ip == "1.1.1.1" else None)
    return e


def policy_of(cps, gp, k):
    """Политика клиента k, как её найдёт ядро: его личная, иначе общая его протокола, иначе общая AmneziaWG."""
    return cps.get(IPS[k]) or cps.get("@" + PROTO[k[0]]) or gp


def groups(on=ALL):
    return [(p, "net", NETS[p]) for p in ALL if p in on]


def nft(e, st, gr=None, **kw):
    """Правила с политиками движка — как build_ruleset, без цели."""
    gp, cps = e._policies(st)
    return nftgen.generate("rt0", {"n1": ["1.2.3.0/24"], "n2": ["5.6.7.0/24"]}, [{"num": u["num"], "snat": "10.9.0.2", "mtu": 1280}
                           for u in UPS], gp, cps, 10443, balance=e.sticky_nums(), quic=True, labels=True, slots={},
                           groups=groups() if gr is None else gr, **kw)


def chain(text, name):
    a = text.index(f"\tchain {name} {{")
    return [x.strip() for x in text[a:text.index("\n\t}", a)].split("\n")[1:]]


# ============================================================================================ хранение
class StorageTest(unittest.TestCase):
    """settings.<протокол>.route, settings.rule_protos, выключенное правило не для AmneziaWG (С15)."""

    def test_no_record_follows_amneziawg(self):
        st = state("up:u1")
        self.assertEqual([protos.route(st, p)["default"] for p in ALL], ["up:u1"] * 3)
        self.assertEqual(protos.followers(st), list(ALL))
        st = state("up:u1", wg="direct")
        self.assertEqual([protos.route(st, p)["default"] for p in ALL], ["up:u1", "direct", "up:u1"])
        self.assertEqual([p for p, _ in protos.routes(st)], ["awg", "wg"])
        protos.drop_route(st, "wg")
        self.assertEqual(protos.followers(st), list(ALL))

    def test_record_is_a_copy(self):
        st = state(bal={"on": True, "skip": ["u1"]})
        protos.set_route(st, "wg", "direct", protos.route(st, "awg")["balance"])
        protos.route(st, "wg")["balance"]["skip"].append("u2")
        protos.route(st, "wg")["balance"]["on"] = False
        self.assertEqual(st["routing"]["balance"], {"on": True, "skip": ["u1"]})

    def test_drop_leaves_no_empty_block(self):
        # у того, кто SOCKS5 не включал, блока нет (в нём пустом — «обе галочки»); запись ушла — и блок
        st = state()
        st["settings"].pop("socks")
        protos.set_route(st, "socks", "block")
        protos.drop_route(st, "socks")
        self.assertNotIn("socks", st["settings"])

    def test_marks_on_disk_and_back(self):
        st = state(rules=[rule("r1", "n1", "direct"), rule("r2", "n2", "up:u1", "awg", "wg"), rule("r3", "n1", "direct", "wg"),
                          {**rule("r4", "n2", "direct", "socks"), "enabled": False}])
        was = copy.deepcopy(st)
        disk = protos.to_disk(st)
        self.assertEqual(st, was)                               # память не тронута
        rs = {r["id"]: r for r in disk["routing"]["rules"]}
        self.assertFalse(any("protos" in r for r in rs.values()))
        # правило не для AmneziaWG у прежнего выпуска выключено, остальные — как были
        self.assertEqual({k: r["enabled"] for k, r in rs.items()}, {"r1": True, "r2": True, "r3": False, "r4": False})
        self.assertEqual(disk["settings"]["rule_protos"], {"r2": {"protos": ["awg", "wg"]}, "r3": {"protos": ["wg"], "on": True},
                                                           "r4": {"protos": ["socks"], "on": False}})
        self.assertEqual(protos.from_disk(copy.deepcopy(disk)), was)

    def test_nothing_marked_same_object(self):
        st = state(rules=[rule("r1", "n1", "direct")])
        self.assertIs(protos.to_disk(st), st)                   # у всех, кому это не нужно, — без копии и без поля
        self.assertNotIn("rule_protos", st["settings"])

    def test_after_the_previous_release(self):
        """Прежний выпуск: правило удалили, другое включили руками, порядок сменили — отметки по id на месте."""
        disk = protos.to_disk(state(rules=[rule("r1", "n1", "direct", "wg"), {**rule("r2", "n2", "block", "wg"), "enabled": False},
                                           rule("r3", "n2", "direct", "socks")]))
        rs = disk["routing"]["rules"]
        disk["routing"]["rules"] = [{**rs[1], "enabled": True}, rs[0], rule("new", "n1", "up:u1")]
        got = protos.from_disk(disk)["routing"]["rules"]
        self.assertEqual([(r["id"], r.get("protos"), r["enabled"]) for r in got],
                         [("r2", ["wg"], True), ("r1", ["wg"], True), ("new", None, True)])

    def test_broken_marks_never_open_a_rule(self):
        """Испорченные отметки: правило «только WireGuard» не становится общим — остаётся выключенным."""
        base = protos.to_disk(state(rules=[rule("r1", "n1", "direct", "wg")]))
        for bad in (None, [], {"r1": None}, {"r1": {"protos": []}}, {"r1": {"protos": "wg"}}, {"r1": {"protos": ["x"]}}, {}):
            d = copy.deepcopy(base)
            d["settings"]["rule_protos"] = bad
            r = protos.from_disk(d)["routing"]["rules"][0]
            self.assertEqual((r["enabled"], r.get("protos")), (False, None), bad)
            self.assertNotIn("rule_protos", d["settings"])

    def test_store_file(self):
        """Настоящий файл: записано — для прежнего выпуска, прочитано — как было; и в копии (snapshot(texts=True))."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "state.json")
        s = Store(path)
        s.mutate(lambda st: (st["upstreams"].append({**UPS[0], "config": "socks5://198.51.100.9:1080", "kind": "socks5"}),
                             st["routing"].update(rules=[rule("r1", st["lists"][0]["id"] if st["lists"] else "x", "direct", "wg")]),
                             protos.set_route(st, "wg", "up:u1", {"on": True, "skip": []})))
        with open(path) as f:
            raw = json.load(f)
        self.assertEqual(raw["routing"]["rules"][0]["enabled"], False)
        self.assertNotIn("protos", raw["routing"]["rules"][0])
        self.assertEqual(raw["settings"]["wg"]["route"], {"default": "up:u1", "balance": {"on": True, "skip": []}})
        again = Store(path).snapshot()
        self.assertEqual((again["routing"]["rules"][0]["protos"], again["routing"]["rules"][0]["enabled"]), (["wg"], True))
        self.assertEqual(protos.route(again, "wg")["default"], "up:u1")
        copy_ = s.snapshot(texts=True)
        self.assertEqual(copy_["settings"]["rule_protos"], {"r1": {"protos": ["wg"], "on": True}})
        self.assertFalse(copy_["routing"]["rules"][0]["enabled"])

    def test_exit_deleted_in_the_previous_release(self):
        """Прежний выпуск о записи протокола не знает и выход удаляет: у нас она — «Блокировать», а не путь AmneziaWG."""
        st = state("direct", wg=("up:gone", {"on": True, "skip": ["gone", "u1"]}), socks="up:u2")
        self.assertTrue(protos.fix_routes(st))
        self.assertEqual(protos.route(st, "wg"), {"default": "block", "balance": {"on": True, "skip": ["u1"]}})
        self.assertEqual(protos.route(st, "socks")["default"], "up:u2")
        self.assertFalse(protos.fix_routes(st))

    def test_references_and_replace(self):
        st = state("up:u1", wg="up:u1", socks="up:u2")
        refs = Store.outbound_refs(st, "up:u1")
        self.assertEqual([(m.key, m.p["proto"]) for m in refs], [("ref.of_proto", "AmneziaWG"), ("ref.of_proto", "WireGuard")])
        self.assertEqual(refs[1].p["proto"], "WireGuard")
        Store.replace_outbound(st, "up:u1", "up:u3")
        self.assertEqual([protos.route(st, p)["default"] for p in ALL], ["up:u3", "up:u3", "up:u2"])


class DowngradeTest(unittest.TestCase):
    """С15: настоящий 1.26.0 (AWGR_PREV_SRC, как PrevReleaseTest) на файле этой версии: правило «только WireGuard» у него
    выключено; он сохранил правила и удалил выход — после возврата «для кого» и «По умолчанию» протоколов на месте."""

    DRIVER = """
import json, sys
sys.path.insert(0, sys.argv[1])
from unittest import mock
from app import lists, panel
from app.api import exits, routing
R = lambda b: type("R", (), {"json": lambda s, *a: b})()
with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
    st = panel.store.snapshot()
    seen = [[r["id"], r["enabled"], sorted(r)] for r in st["routing"]["rules"]]
    live = [r["id"] for r in panel.engine.policy_for(st, None)["rules"]]
    rules = st["routing"]["rules"]
    exits.edit_upstream(R({"name": "renamed there"}), "u2")
    routing.put_routing(R({"default": "direct", "rules": [rules[2], {**rules[0], "comment": "edited there"}, rules[1]]}))
    exits.del_upstream(R({"replace": "direct"}), "u1")
print(json.dumps({"seen": seen, "live": live, "rule_fields": [sorted(r) for r in panel.store.snapshot()["routing"]["rules"]]}))
"""

    def test_forward_back_and_forward(self):
        src = os.environ.get("AWGR_PREV_SRC")
        if not src:
            if os.environ.get("AWGR_TEST_PREV") == "1":
                self.fail("AWGR_PREV_SRC is not set: the previous release's code is needed")
            self.skipTest("AWGR_PREV_SRC: the previous release's code (git archive v<previous>)")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "state.json")

        def fn(st):
            st["lists"] = [{"id": "n1", "kind": "custom", "name": "n1", "source": "1.2.3.0/24", "count": 1}]
            st["upstreams"] = [{"id": f"u{n}", "num": n, "name": f"x{n}", "enabled": True, "fallback": "block",
                                "config": f"socks5://198.51.100.{n}:1080"} for n in (1, 2)]
            st["routing"].update(default="up:u2", rules=[rule("r1", "n1", "direct", "wg", comment="office"),
                                                         rule("r2", "n1", "up:u2", "awg", "socks"), rule("r3", "n1", "up:u2")])
            protos.set_route(st, "wg", "up:u1")
            protos.set_route(st, "socks", "up:u2", {"on": True, "skip": ["u1"]})
            st["upstreams"][1].update(width_down=300.0, width_up=50.0)          # ширина канала (часть 2б): там её нет
        Store(p).mutate(fn)
        r = subprocess.run([sys.executable, "-c", self.DRIVER, os.path.abspath(src)], capture_output=True, text=True, cwd=d, timeout=120,
                           env={**os.environ, "DATA_DIR": d, "DRY_RUN": "1", "PANEL_PASSWORD": "prev-test", "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        out = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual([x[:2] for x in out["seen"]], [["r1", False], ["r2", True], ["r3", True]])
        self.assertEqual(out["live"], ["r2", "r3"])             # клиентов AmneziaWG правило WireGuard не касается
        self.assertFalse([1 for x in out["rule_fields"] if "protos" in x])
        st = Store(p).snapshot()
        self.assertEqual([(x["id"], x.get("protos"), x["enabled"], x["comment"]) for x in st["routing"]["rules"]],
                         [("r3", None, True, ""), ("r1", ["wg"], True, "edited there"), ("r2", ["awg", "socks"], True, "")])
        # выход WireGuard удалили там: у него «Блокировать», а не путь AmneziaWG («Напрямую»); у SOCKS5 — как было
        self.assertEqual([protos.route(st, x)["default"] for x in ALL], ["direct", "block", "up:u2"])
        self.assertEqual(protos.route(st, "socks")["balance"], {"on": True, "skip": []})
        u = Store.upstream(st, "u2")
        self.assertEqual((u["name"], u["width_down"], u["width_up"]), ("renamed there", 300.0, 50.0))     # после возврата — на месте


# ============================================================================================ политики
class PolicyTest(unittest.TestCase):
    def test_rules_for_their_protocol(self):
        st = state(rules=[rule("r1", "n1", "up:u1"), rule("r2", "n2", "direct", "wg"), rule("r3", "n2", "up:u2", "awg", "socks")])
        e = engine()
        ids = lambda pk: [r["id"] for r in e.policy_for(st, pk)["rules"]]  # noqa: E731
        self.assertEqual([ids(k) for k in ("a5", "w5", "s5")], [["r1", "r3"], ["r1", "r2"], ["r1", "r3"]])
        # и «любой клиент» — новый, которого панель ещё не знает
        self.assertEqual([ids(k) for k in (None, "@awg", "@wg", "@socks")], [["r1", "r3"], ["r1", "r3"], ["r1", "r2"], ["r1", "r3"]])

    def test_own_rules_of_a_client_are_his(self):
        st = state(rules=[rule("r2", "n2", "direct", "awg")],
                   clients={"w5": {"outbound": "inherit", "rules_mode": "custom", "rules": [rule("c", "n1", "block")]}})
        self.assertEqual([r["id"] for r in engine().policy_for(st, "w5")["rules"]], ["c"])

    def test_default_of_each(self):
        st = state("up:u1", wg="up:u2", clients={"w6": {"outbound": "direct"}})
        e = engine()
        gp, cps = e._policies(st)
        self.assertEqual({k: policy_of(cps, gp, k)["default"] for k in ("a5", "w5", "w6", "s5")},
                         {"a5": 1, "w5": 2, "w6": "direct", "s5": 1})
        self.assertEqual((cps["@wg"]["default"], cps["@socks"]["default"]), (2, 1))

    def test_switched_off_has_no_common_policy(self):
        _, cps = engine(("a5",))._policies(state("up:u1", wg="up:u2", on=("awg",)))
        self.assertFalse([k for k in cps if k.startswith("@")])

    def test_protocol_of_a_client(self):
        e = engine()
        self.assertEqual([e.proto_of(k) for k in (None, "a5", "w5", "s5", "@wg", "@x", "unknown")],
                         ["awg", "awg", "wg", "socks", "wg", "awg", "awg"])
        e.clients = [{"public_key": "a5", "ip": "10.8.2.9", "proto": "wg"}]         # новый список — новый ответ
        self.assertEqual(e.proto_of("a5"), "wg")


# ============================================================================================ nftables
class RulesetTest(unittest.TestCase):
    """Клиент, которого панель ещё не знает (запись появилась миг назад), — по «По умолчанию» своего протокола."""

    def test_same_text_without_own_records(self):
        """Ни у кого своей записи — текст правил тот же, что без протоколов вовсе (у обновившихся правила не меняются)."""
        rs = [rule("r1", "n1", "up:u1"), rule("d", "d1", "up:u2")]
        cl = {"w6": {"outbound": "up:u3"}, "a6": {"outbound": "block"}}
        for st in (state("up:u1", rules=rs, clients=cl), state("up:u1", wg="up:u1", rules=rs, clients=cl)):
            e = engine()
            gp, cps = e._policies(st)
            self.assertIn("@wg", cps)
            old = {k: v for k, v in cps.items() if not k.startswith("@")}
            kw = {"balance": set(), "quic": True, "labels": True, "slots": {}}
            args = ("rt0", {"n1": ["1.2.3.0/24"]}, [{"num": n} for n in (1, 2, 3)], gp)
            self.assertEqual(nftgen.generate(*args, cps, 10443, groups=groups(), **kw), nftgen.generate(*args, old, 10443, **kw))
            self.assertNotIn("@", "".join(nftgen.layout(gp, cps, {1, 2, 3})[1]))

    def goto(self, text):
        """Куда ведёт c_prerouting: [(условие, выход политики)] после карты клиентов."""
        ls = chain(text, "c_prerouting")
        i = ls.index("ip saddr vmap @clients")
        out = []
        for x in ls[i + 1:]:
            who, _, n = x.rpartition("goto ")
            out.append((who.strip(), re.search(r"goto (o_\w+)", chain(text, n)[-1]).group(1)))
        return out

    def test_router_lines_by_subnet(self):
        self.assertEqual(self.goto(nft(engine(), state("up:u1", wg="up:u2", socks="block"))),
                         [("ip saddr 10.8.2.0/24", "o_u2"), ("ip saddr 10.8.3.0/24", "o_block"), ("", "o_u1")])

    def test_host_lines_by_interface(self):
        gr = [("awg", "iface", "awg0"), ("wg", "iface", "awgw0"), ("socks", "iface", "awgs0")]
        self.assertEqual(self.goto(nft(engine(), state("up:u1", wg="up:u2"), gr)), [('iifname "awgw0"', "o_u2"), ("", "o_u1")])

    def test_known_client_like_amneziawg_keeps_it(self):
        """У WireGuard своё «По умолчанию», а у клиента WireGuard политика вышла как общая AmneziaWG: он — в карте явно, иначе
        строка его протокола увела бы его на другой выход."""
        st = state("up:u1", wg="up:u2", clients={"w6": {"outbound": "up:u1"}})
        text = nft(engine(), st)
        el = re.search(r"map clients \{.*?elements = \{(.*?)\}", text, re.S).group(1)
        self.assertIn("10.8.2.6 : goto p_global", el)

    def test_rule_for_wireguard_only(self):
        """Правило «только WireGuard» при одинаковом «По умолчанию»: у WireGuard своя строка, у AmneziaWG правила нет."""
        text = nft(engine(), state("direct", rules=[rule("r", "n1", "up:u1", "wg")]))
        self.assertFalse([x for x in chain(text, "p_global") if "@l_n1" in x])
        name = next(x for x in chain(text, "c_prerouting") if x.startswith("ip saddr 10.8.2.0/24")).rpartition(" ")[2]
        self.assertTrue([x for x in chain(text, name) if "@l_n1" in x and "o_u1" in x])

    def quic(self, text):
        a = text.index("queue num")
        b = text.rindex("\tchain ", 0, a)
        return [x.strip() for x in text[b:text.index("\n\t}", a)].split("\n") if "queue" in x or "return" in x and "saddr" in x
                or "iifname" in x and "return" in x]

    def test_quic_queue_by_protocol(self):
        """Правило по сайтам только у WireGuard: QUIC его нового клиента — в очередь, а нового клиента AmneziaWG — нет."""
        text = nft(engine(), state("direct", rules=[rule("d", "d1", "up:u1", "wg")]))
        q = self.quic(text)
        i = next(k for k, x in enumerate(q) if x.startswith("ip saddr 10.8.2.0/24"))
        self.assertIn("queue num", q[i])
        self.assertLess(next(k for k, x in enumerate(q) if "@q_skip" in x), i)          # личная политика — раньше общей
        self.assertFalse([x for x in q if x.startswith("queue num")])                    # AmneziaWG — мимо очереди
        text = nft(engine(), state("direct", rules=[rule("d", "d1", "up:u1", "awg")]))
        q = self.quic(text)
        self.assertTrue([x for x in q if x.startswith("ip saddr 10.8.2.0/24") and x.endswith("return")])
        self.assertTrue(q[-1].startswith("queue num"))

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft") and shutil.which("unshare"), "nft -c as root")
    def test_kernel_accepts(self):
        gr = [("awg", "iface", "awg0"), ("wg", "iface", "awgw0"), ("socks", "iface", "awgs0")]
        for st in (state("up:u1", wg="up:u2", socks="block"),
                   state("up:u1", wg="direct", rules=[rule("r", "n1", "up:u1", "wg"), rule("d", "d1", "up:u3", "awg")])):
            for g in (groups(), gr):
                with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
                    f.write(nft(engine(), st, g))
                self.addCleanup(os.unlink, f.name)
                p = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", f.name], capture_output=True, text=True)
                # очереди ядра (QUIC) в песочнице может не быть — это видно по её строке; остальное обязано приняться
                if "queue" in p.stderr:
                    with open(f.name) as x:
                        body = re.sub(r"queue num \d+ bypass", "accept", x.read())
                    p = subprocess.run(["unshare", "-rn", "nft", "-c", "-f", "/dev/stdin"], input=body, capture_output=True, text=True)
                self.assertEqual(p.returncode, 0, p.stderr)

    def test_engine_gives_groups(self):
        e = engine()
        for n in ("_cidrs", "strict", "limit_rates", "docker_block", "link_info", "own_nets"):
            setattr(e, n, mock.Mock(return_value=None))
        e._cidrs.return_value = []
        e._sniff_slots, e.sni_state = {}, None
        t = mock.Mock(kind="router", link=dict(tr.LAY), key="r", pid=1, iface="rt0")
        e._vpn_addr = lambda tg, pr: "10.8.1.0"
        with mock.patch.object(system, "client_groups", return_value=groups()):
            text = e.build_ruleset(t, state("up:u1", wg="up:u2"), iface="rt0")
            self.assertIn("ip saddr 10.8.2.0/24 goto p_", text)
            self.assertEqual(e.proto_nets(t), NETS)
        with mock.patch.object(config, "DRY_RUN", False):
            self.assertEqual(e.proto_nets(da.host()), {"awg": NETS["awg"], "wg": NETS["wg"]})


# ============================================================================================ «Напрямую» протокола
class DirectTest(unittest.TestCase):
    """Ч2б.03: «Напрямую» клиента — с основного исходящего адреса его протокола: правила, «По умолчанию», резерв выхода, DNS."""

    def setUp(self):
        # у AmneziaWG основной — A1, у WireGuard — A2, у SOCKS5 — адрес системы
        self.e = engine()
        self.e._addr_live = {A1: 1, A2: 2}
        self.s = state("direct", out_hosts=[A1], out_main=A1)
        self.s["settings"]["wg"].update(out_hosts=[A2], out_main=A2)
        p = mock.patch.object(type(self.e), "direct_out", lambda s, out, st, proto="awg":
                              (lambda a: "direct" if a == "system" else nftgen.Addr(a, s._addr_live[a]))(srcaddr.addr_of(st, out, proto)))
        p.start()
        self.addCleanup(p.stop)

    def test_default_rules_and_fallback(self):
        st = self.s
        st["routing"]["rules"] = [rule("r", "n1", "direct"), rule("p", "n2", "direct@" + A1)]
        st["upstreams"][0]["fallback"] = "direct"
        st["clients"] = {"w6": {"outbound": "up:u1"}, "a6": {"outbound": "up:u1"}}
        self.e.health["u1"] = {"healthy": False, "state": "stale"}
        gp, cps = self.e._policies(st)
        of = lambda k: getattr(d := policy_of(cps, gp, k)["default"], "k", d)  # noqa: E731
        self.assertEqual([of(k) for k in ("a5", "a6", "w5", "w6", "s5")], [1, 1, 2, 2, "direct"])   # и у резерва выхода
        first = lambda k: [getattr(o, "k", o) for _, o in policy_of(cps, gp, k)["rules"]]  # noqa: E731
        self.assertEqual([first(k) for k in ("a5", "w5", "s5")], [[1, 1], [2, 1], ["direct", 1]])   # выбранный адрес — всем

    def test_domain_rules_carry_the_protocol(self):
        st = self.s
        st["routing"].update(default="up:u2", rules=[rule("d", "d1", "direct")])
        gp, cps = self.e._policies(st)
        outs = {k: policy_of(cps, gp, k)["domain"][0][1] for k in ("a5", "w5", "s5")}
        self.assertEqual(outs, {"a5": "direct", "w5": "direct~wg", "s5": "direct~socks"})
        self.assertEqual([getattr(self.e.resolve(o, st), "k", "direct") for o in outs.values()], [1, 2, "direct"])
        self.assertEqual(len(nftgen.layout(gp, cps, {1, 2, 3})[0]), 3)

    def test_same_address_same_strings(self):
        st = state("up:u2", rules=[rule("d", "d1", "direct")])
        gp, cps = self.e._policies(st)
        self.assertEqual({policy_of(cps, gp, k)["domain"][0][1] for k in ("a5", "w5", "s5")}, {"direct"})

    def test_tag(self):
        st = self.s
        self.assertEqual([srcaddr.tag(st, o, "wg") for o in ("direct", "up:u1", "block", "direct@" + A1)],
                         ["direct~wg", "up:u1~wg", "block", "direct@" + A1])
        self.assertEqual(srcaddr.tag(st, "direct", "awg"), "direct")
        self.assertEqual([srcaddr.untag(x) for x in ("direct~wg", "up:u1~socks", "direct", "up:a~b")],
                         [("direct", "wg"), ("up:u1", "socks"), ("direct", None), ("up:a~b", None)])

    def test_fold_keeps_a_chosen_address(self):
        """«Напрямую — A1» в общем правиле: у AmneziaWG это основной, у WireGuard — нет: остаётся выбранным, иначе клиенты
        WireGuard пошли бы с A2. В правиле только для AmneziaWG — просто «Напрямую» (переезжает вместе с основным)."""
        st = self.s
        v = "direct@" + A1
        self.assertEqual(srcaddr.fold(st, v), v)
        self.assertEqual(srcaddr.fold(st, v, ["awg"]), "direct")
        self.assertEqual(srcaddr.fold(st, "direct@" + A2, ["wg"]), "direct")
        self.assertEqual(srcaddr.fold(st, "direct@" + A2, ["awg"]), "direct@" + A2)
        st["settings"]["wg"]["on"] = st["settings"]["socks"]["on"] = False      # включён один — как до этапа 3.1
        self.assertEqual(srcaddr.fold(st, v), "direct")
        st = self.s = state(out_hosts=[A1], out_main=A1, on=("awg",), rules=[rule("r", "n1", v, "awg"), rule("q", "n1", v)])
        srcaddr.normalize(st)
        self.assertEqual([r["outbound"] for r in st["routing"]["rules"]], ["direct", "direct"])

    def test_dns_leg_of_a_blocked_client(self):
        """«По умолчанию — Блокировать»: запросы DNS, для которых нет правила, — с основного адреса протокола клиента."""
        st = self.s
        for p in ("awg", "wg"):
            protos.set_route(st, p, "block")
        st["routing"]["rules"] = [rule("r", "n1", "direct")]        # разрешено хоть что-то: иначе — отказ (этап 3.2, часть 7)
        route = lambda eff: None if eff == "block" else {"mark": getattr(eff, "k", eff), "tcp": False}  # noqa: E731
        got = {k: self.e.dns_path(st, k, "block", route, ["8.8.8.8"])[0]["mark"] for k in ("a5", "w5")}
        self.assertEqual(got, {"a5": 1, "w5": 2})

    def test_change_of_the_main_address_cuts_only_its_clients(self):
        self.e.target, st = None, self.s
        new = copy.deepcopy(st)
        new["settings"]["wg"].update(out_main="")
        a, b = self.e.paths(st), self.e.paths(new)
        self.assertEqual(sorted(ip for ip in a if a[ip] != b[ip]), [IPS["w5"], IPS["w6"]])

    def test_where_the_main_address_stands(self):
        """Вопрос перед сменой основного адреса WireGuard — о местах WireGuard, а не AmneziaWG."""
        st = self.s
        protos.set_route(st, "wg", "direct")
        st["routing"]["rules"] = [rule("r", "n1", "direct", "awg"), rule("q", "n1", "direct", "wg")]
        st["clients"] = {"a5": {"outbound": "direct", "name": "a5"}, "w5": {"outbound": "direct", "name": "w5"}}
        st["upstreams"][0]["fallback"] = "up:u2"
        keys = lambda p, a: [(m.key, m.p.get("client") or m.p.get("n") or m.p.get("rule") or "")  # noqa: E731
                             for m in srcaddr.refs(st, a, p, self.e.proto_of)]
        wg, awg = keys("wg", A2), keys("awg", A1)
        self.assertIn(("ref.client", "w5"), wg)
        self.assertNotIn(("ref.client", "a5"), wg)
        self.assertIn(("ref.client", "a5"), awg)
        self.assertNotIn(("ref.client", "w5"), awg)
        self.assertIn("ref.of_proto", [k for k, _ in wg])
        self.assertIn("ref.of_proto", [k for k, _ in awg])      # записей две — обе с именем (часть 2а)
        srv = users.ServerManager(self.e)
        self.assertIn("moved", srv._addr_changes(st, {"out_main": ""}, "wg"))
        st["settings"]["wg"]["on"] = False                      # выключен — переезжать некому
        self.assertFalse((srv._addr_changes(st, {"out_main": ""}, "wg") or {}).get("moved"))

    def test_same_main_address_but_only_its_own_places(self):
        """Основной у обоих один, меняют его у WireGuard: правила «только AmneziaWG» и её «По умолчанию» никуда не едут."""
        st = state("direct", out_hosts=[A1], out_main=A1, rules=[rule("r", "n1", "direct", "awg"), rule("q", "n2", "direct")], wg="direct")
        st["settings"]["wg"].update(out_hosts=[A1], out_main=A1)
        got = srcaddr.refs(st, A1, "wg", self.e.proto_of)
        self.assertEqual([m.key for m in got], ["ref.of_proto", "ref.rule"])
        self.assertEqual(len(srcaddr.refs(st, A1, "awg", self.e.proto_of)), 3 + len(UPS))      # и подключения выходов

    def test_places_name_their_address(self):
        st = self.s
        protos.set_route(st, "wg", "direct")
        st["clients"] = {"w5": {"outbound": "direct"}}
        st["routing"]["rules"] = [rule("r", "n1", "direct", "wg"), rule("q", "n1", "direct")]
        at = {k: srcaddr.addr_of(st, o[f], srcaddr.place_proto(st, k, self.e.proto_of)) for k, o, f, _ in srcaddr.places(st)}
        self.assertEqual({k: at[k] for k in ("default", "default@wg", "client:w5", "rule:r:outbound", "rule:q:outbound")},
                         {"default": A1, "default@wg": A2, "client:w5": A2, "rule:r:outbound": A2, "rule:q:outbound": A1})


# ============================================================================================ посредник и DNS
class ProgramsTest(da.LiveData):
    """Настройки программ (посредник, DNS на сервере) от настоящих _policies и layout — и что по ним решают сами программы."""

    def setUp(self):
        super().setUp()
        mk = lambda: mock.Mock(pid=7, poll=lambda: None)  # noqa: E731
        for p in (mock.patch.object(dns_mod, "_trim_log"), mock.patch.object(dns_mod.time, "sleep"),
                  mock.patch.object(sni_mod, "_trim_log"), mock.patch.object(sni_mod.time, "sleep"),
                  mock.patch("app.wginput.read_conf", return_value=awgserver.parse(da.WG_CONF)),
                  mock.patch.object(dns_mod.subprocess, "Popen", side_effect=lambda *a, **k: mk())):
            p.start()
            self.addCleanup(p.stop)
        for lid in ("d1", "d2"):
            os.makedirs(os.path.dirname(domains.path_for(lid)), exist_ok=True)
            with open(domains.path_for(lid), "w") as f:
                f.write(f"{lid}.test\n")

    def run_(self, st, host, what, ks=tuple(IPS)):
        e = engine(ks)
        e._sniff_slots, e.sni, e.sni_state, e._sni_retry, e._sni_shared_devs = {}, None, None, 0.0, set()
        on = [p for p in ALL if protos.is_on(st, p)]
        if host:
            t = da.host(awg_off="awg" not in on, wg_net=NETS["wg"] if "wg" in on else None)
            if "socks" in on:
                t.socks_net, t.socks_lay = s9.NET, s9.CAB
            ctx = mock.patch.object(config, "DRY_RUN", config.DRY_RUN)
        else:
            t = mock.Mock(kind="router", link=dict(tr.LAY), key="r", pid=1)
            e._vpn_addr = lambda tg, pr: {"awg": "10.8.1.0", "wg": "10.8.2.1"}.get(pr)
            e.tunnel_addr = lambda tg: ("10.255.255.242", "10.255.255.240/28")
            e.client_subnets = lambda tg, la: [NETS[p] for p in on]
            ctx = mock.patch.object(system, "client_groups", return_value=groups(on))
        with ctx:
            if what == "dns":
                e._sync_dns(t, st)
                path = dns_mod.DNS_CONF
            else:
                e._sync_sni(t, st)
                path = sni_mod.SNI_CONF
        with open(path) as f:
            return json.load(f)

    # ---- DNS
    def dns(self, cfg):
        f = os.path.join(tempfile.mkdtemp(), "dns.json")
        with open(f, "w") as x:
            json.dump(cfg, x)
        return dnsproxy.Proxy(f)

    def test_dns_unknown_client_by_protocol(self):
        st = state("direct", wg="up:u2", rules=[rule("d", "d1", "up:u1", "awg"), rule("w", "d2", "up:u3", "wg")],
                   clients={"w6": {"outbound": "direct"}})
        for host in (True, False):
            cfg = self.run_(st, host, "dns")
            # у SOCKS5 «По умолчанию» как у AmneziaWG, а правила d1 нет: политика — тоже своя
            self.assertEqual(set(cfg["nets"]), {NETS["wg"], NETS["socks"]})
            self.assertNotIn("@", "".join([*cfg["routes"], *cfg["dom"]["clients"]]))
            p = self.dns(cfg)
            m = lambda ip: p.route(ip)["mark"]  # noqa: E731
            self.assertEqual([m(ip) for ip in ("10.8.1.5", "10.8.1.77", "10.8.2.5", "10.8.2.77", "10.8.2.6")],
                             [0, 0, M(2), M(2), 0])
            way = lambda ip, d: (p.domain_route(ip, d) or (None,))[0]  # noqa: E731
            self.assertEqual([(way(ip, "d1.test.") or {}).get("mark") for ip in ("10.8.1.77", "10.8.2.77", "10.8.2.5")],
                             [M(1), None, None])
            self.assertEqual([(way(ip, "d2.test.") or {}).get("mark") for ip in ("10.8.1.77", "10.8.2.77", "10.8.2.5")],
                             [None, M(3), M(3)])

    def test_dns_of_a_new_client_with_blocked_default(self):
        """У WireGuard «По умолчанию — Блокировать», а к серверу DNS ведёт его правило: и новый клиент спрашивает DNS этим
        правилом, а не по политике AmneziaWG."""
        st = state("direct", wg="block", rules=[rule("r", "n1", "up:u3", "wg")])
        p = self.dns(self.run_(st, True, "dns"))                # 1.1.1.1 — в списке n1 (engine)
        self.assertEqual([p.route(ip)["mark"] for ip in ("10.8.1.77", "10.8.2.77", "10.8.2.5")], [0, M(3), M(3)])

    def test_dns_as_before_without_own_records(self):
        cfg = self.run_(state("up:u1", clients={"w6": {"outbound": "up:u2"}}), True, "dns")
        self.assertNotIn("nets", cfg)
        self.assertEqual(set(cfg["routes"]), {IPS["w6"]})           # только отличные от общего, как раньше
        self.assertEqual(set(cfg["dom"]["clients"]), {IPS["w6"]})

    def test_switch_stays_light(self):
        """Выключатель протокола при своих «По умолчанию» — всё ещё лёгкое перечитывание (Ч1а.01); смена выхода — нет."""
        cases = [state("direct", wg="up:u2"),
                 # личные настройки те же, что общие: в настройках программы они есть, только пока протоколы различаются
                 state("up:u1", wg="up:u2", clients={"a6": {"outbound": "up:u1"}, "w6": {"outbound": "up:u1"}}),
                 state("up:u1", wg="up:u2", rules=[rule("d", "d1", "up:u3")],
                       clients={"a6": {"outbound": "up:u1"}, "a5": {"rules_mode": "custom", "rules": [rule("d", "d1", "up:u3")]}}),
                 state("up:u1", wg="direct", socks="block", clients={"w6": {"outbound": "up:u1"}}),
                 state("up:u1", wg="up:u2", rules=[rule("d", "d1", "up:u3", "wg"), rule("q", "d2", "up:u3")])]
        for host in (True, False):
            for st in cases:
                full = self.run_(st, host, "dns")
                for off in ALL:
                    part = copy.deepcopy(st)
                    part["settings"]["awg_on" if off == "awg" else off] = False if off == "awg" else \
                        {**part["settings"][off], "on": False}
                    cfg = self.run_(part, host, "dns", [k for k in IPS if PROTO[k[0]] != off])
                    with self.subTest(host=host, off=off):
                        self.assertNotEqual(full, cfg)
                        self.assertTrue(dnsproxy.listen_only(full, cfg))
                        self.assertTrue(dnsproxy.listen_only(cfg, full))
        a = self.run_(state("direct", wg="up:u2"), True, "dns")
        self.assertFalse(dnsproxy.listen_only(a, self.run_(state("direct", wg="up:u3"), True, "dns")))
        self.assertFalse(dnsproxy.listen_only(a, self.run_(state("direct"), True, "dns")))
        # тот же путь, но у WireGuard — правило: имена его клиентов пойдут иначе
        b = self.run_(state("direct", wg="up:u2", rules=[rule("d", "d1", "up:u3", "wg")]), True, "dns")
        self.assertFalse(dnsproxy.listen_only(a, b))

    # ---- посредник
    def test_handler_unknown_client_by_protocol(self):
        st = state("direct", wg="up:u2", rules=[rule("d", "d1", "up:u1", "awg"), rule("w", "d2", "up:u3", "wg")],
                   clients={"w6": {"rules_mode": "custom", "rules": [], "outbound": "direct"}})
        for host in (True, False):
            cfg = self.run_(st, host, "sni")
            self.assertEqual(set(cfg["net_policy"]), {NETS["wg"], NETS["socks"]})
            s = sniproxy.Sniffer.__new__(sniproxy.Sniffer)
            s.cfg = cfg
            rules = lambda ip: [r["lists"] for r in s.policy(ip).get("rules") or []]  # noqa: E731
            self.assertEqual([rules(ip) for ip in ("10.8.1.5", "10.8.1.77", "10.8.2.5", "10.8.2.77")],
                             [[["d1"]], [["d1"]], [["d2"]], [["d2"]]])
            # клиент WireGuard без правил по сайтам — не по политике своего протокола и не по общей
            self.assertIn(IPS["w6"], cfg["client_policy"])
            self.assertEqual(rules(IPS["w6"]), [])

    def test_handler_as_before_without_own_records(self):
        cfg = self.run_(state("direct", rules=[rule("d", "d1", "up:u1")], clients={"w6": {"outbound": "up:u2"}}), True, "sni")
        self.assertNotIn("net_policy", cfg)
        self.assertEqual(set(cfg["client_policy"]), {IPS["w6"]})


# ============================================================================================ балансировка
class BalanceTest(unittest.TestCase):
    def test_each_record_its_own(self):
        st = state("direct", wg=("direct", {"on": True, "skip": ["u1"]}), bal={"on": True, "skip": ["u2", "u3"]})
        e = engine()
        e._balance(st)
        self.assertEqual({k: e.bal[k] for k in ("a5", "a6", "s5")}, dict.fromkeys(("a5", "a6", "s5"), "u1"))     # SOCKS5 — с AmneziaWG
        self.assertEqual({e.bal["w5"], e.bal["w6"]}, {"u2", "u3"})
        self.assertEqual((e.bal_new, e.bal_nums), ("u1", {1, 2, 3}))
        self.assertIn(e.bal_of(st, "wg")["new"], ("u2", "u3"))
        self.assertEqual(e.default_out(st, None), "up:u1")
        self.assertIn(e.default_out(st, "@wg"), ("up:u2", "up:u3"))     # новый клиент WireGuard
        self.assertEqual(e.default_out(st, "@socks"), "up:u1")
        _, cps = e._policies(st)
        self.assertIsInstance(cps[IPS["w5"]]["default"], nftgen.Sticky)

    def test_only_wireguard_balances(self):
        st = state("up:u1", wg=("block", {"on": True, "skip": []}))
        e = engine()
        e._balance(st)
        self.assertEqual(set(e.bal), {"w5", "w6"})
        self.assertEqual([e.policy_for(st, k)["balanced"] for k in ("a5", "w5", "s5")], [False, True, False])
        self.assertEqual(e.default_out(st, "a5"), "up:u1")

    def test_new_record_keeps_clients_on_their_exits(self):
        """WireGuard отделили от AmneziaWG с той же балансировкой: клиенты — на своих нынешних выходах, соединения целы."""
        b = {"on": True, "skip": []}
        e = engine()
        e._balance(state("direct", bal=b))
        # раскладка, которой балансировщик сам не сделал бы: все клиенты WireGuard — на u3
        e.balancer.assign.update(w5="u3", w6="u3")
        e._balance(state("direct", bal=b))
        was = dict(e.bal)
        self.assertEqual((was["w5"], was["w6"]), ("u3", "u3"))
        for st in (state("direct", wg=("direct", dict(b)), bal=b), state("direct", bal=b)):
            e._balance(st)
            self.assertEqual(e.bal, was)

    def test_rule_groups_only_its_clients(self):
        st = state(rules=[rule("rb", "n1", "up:u1", "wg", balance=["u1", "u2"], balance_fb="block")])
        e = engine()
        e._balance(st)
        self.assertEqual(set(e.rbal_plan["rb"]), {"w5", "w6"})

    def test_no_members_falls_back_to_its_own_default(self):
        st = state("direct", wg=("block", {"on": True, "skip": ["u2", "u3"]}))
        e = engine(down=("u1",))
        e._balance(st)
        self.assertEqual(e.default_out(st, "w5"), "block")
        e.health["u1"] = {"healthy": False, "state": "connecting"}      # подключается — блок, а не запасной
        st = state("direct", wg=("direct", {"on": True, "skip": ["u2", "u3"]}))
        e._balance(st)
        self.assertEqual((e.default_out(st, "w5"), e.default_out(st, "@wg"), e.default_out(st, "a5")), ("block", "block", "direct"))

    def test_state_answer(self):
        st = state("direct", wg=("direct", {"on": True, "skip": ["u1"]}), bal={"on": True, "skip": ["u2", "u3"]})
        e = engine()
        e._balance(st)
        with mock.patch.object(api_state, "engine", e):
            got = api_state._bal_protos(st, {p: {m["id"] for m in e.balance_members(st, p)} for p, _ in protos.routes(st)})
        self.assertEqual(got["awg"], {"members": ["u1"], "clients": {"u1": 2}})
        self.assertEqual(got["wg"]["members"], ["u2", "u3"])
        self.assertEqual(sum(got["wg"]["clients"].values()), 2)
        self.assertEqual(got["socks"], {"members": ["u1"], "clients": {"u1": 1}})


# ============================================================================================ обрыв соединений, лимиты
class ReconnectTest(unittest.TestCase):
    def moved(self, a, b):
        e = engine()
        x, y = e.paths(a), e.paths(b)
        return sorted(k for k, ip in IPS.items() if x[ip] != y[ip])

    def test_only_those_whose_path_changed(self):
        a = state("up:u1", wg="up:u2")
        self.assertEqual(self.moved(a, state("up:u3", wg="up:u2")), ["a5", "a6", "s5"])         # SOCKS5 следует AmneziaWG
        self.assertEqual(self.moved(a, state("up:u1", wg="up:u3")), ["w5", "w6"])
        self.assertEqual(self.moved(a, state("up:u1")), ["w5", "w6"])
        self.assertEqual(self.moved(state("up:u1"), state("up:u1", wg="up:u1")), [])            # отделили, а путь тот же
        self.assertEqual(self.moved(state(rules=[rule("r", "n1", "up:u1")]), state(rules=[rule("r", "n1", "up:u1", "wg")])),
                         ["a5", "a6", "s5"])

    def test_exit_limit_closes_followers_of_every_record(self):
        e = engine()
        e.note_change = mock.Mock()
        st = state("direct", wg="up:u1", socks=("up:u1", {"on": True, "skip": []}))
        before = copy.deepcopy(st)
        e.limit_reached(st, exits={"u1": "block"})
        old, new = e.note_change.call_args.args[:2]
        self.assertEqual([protos.route(new, p)["default"] for p in ALL], ["direct", "block", "up:u1"])   # у балансировки — сама
        self.assertEqual(st, before)                            # настоящие настройки не тронуты
        self.assertEqual(protos.route(old, "wg")["default"], "up:u1")


# ============================================================================================ проверка маршрута, учёт
class TraceTest(unittest.TestCase):
    def test_any_client_of_a_protocol(self):
        st = state("up:u1", wg="direct", socks=("block", {"on": True, "skip": ["u1", "u3"]}),
                   rules=[rule("r", "n1", "up:u2", "wg", comment="office")])
        e = engine()
        e._balance(st)
        e.store = mock.Mock(snapshot=lambda: copy.deepcopy(st))
        e.matcher = mock.Mock(contains=lambda lid, ip: "1.2.3.0/24" if ip == "1.2.3.4" and lid == "n1" else None)
        got = {w: [e.trace(w, ip)["result"] for ip in ("1.2.3.4", "9.9.9.9")] for w in (None, "@wg", "@socks", "w5", "a5")}
        self.assertEqual(got, {None: ["up:u1"] * 2, "@wg": ["up:u2", "direct"], "@socks": ["up:u2"] * 2, "w5": ["up:u2", "direct"],
                               "a5": ["up:u1"] * 2})

    def test_api_takes_it(self):
        with mock.patch.object(panel.engine, "trace", side_effect=lambda *a: {"steps": []}) as tr_, \
                mock.patch.object(panel.engine, "resolve_name", return_value=("9.9.9.9", "direct")) as rn:
            for c in ("@wg", "@socks", "@awg"):
                api_routing.trace_target(c, "9.9.9.9")
                self.assertEqual(tr_.call_args.args[0], c)
                # и имя сайта разбирается так, как у клиента этого протокола: у своего DNS правила — свой выход
                api_routing.trace_target(c, "example.com")
                self.assertEqual(rn.call_args.args[0], c)
            self.assertFalse(api_routing.any_of("@x"))


class AccountTest(unittest.TestCase):
    D = config.RULE_DEFAULT_SLOT

    def test_default_total_of_each_protocol(self):
        st = state("up:u1", wg="up:u2", rules=[rule("r1", "n1", "block", "awg"), rule("r2", "n2", "block", "wg"), rule("r3", "n1", "direct")],
                   clients={"w6": {"outbound": "direct"}})
        e = engine()
        of = e.rule_keys(st)
        self.assertEqual([of(IPS[k], self.D) for k in ("a5", "w5", "s5", "w6")],
                         [("_d", "_default"), ("_d", "_default_wg"), ("_d", "_default_socks"), ("_d", None)])
        self.assertEqual([of(IPS[k], 0) for k in ("a5", "w5", "s5")], [("r1", "r1"), ("r2", "r2"), ("r3", "r3")])
        self.assertEqual(e.rule_slots(st), [0, 1, self.D])
        self.assertTrue(all(traffic.RULE_RE.match(traffic.general_default(p)) for p in ALL))      # файл учёта их хранит

    def test_slots_cover_a_new_client(self):
        """Правила — только у WireGuard, а клиентов ещё нет: номера его правил в таблице учёта есть (метки ставит и его
        общая политика)."""
        st = state(rules=[rule(f"r{i}", "n1", "block", "wg") for i in range(3)])
        self.assertEqual(engine(()).rule_slots(st), [0, 1, 2, self.D])

    def report(self, rules):
        e = engine()
        e.notifier = mock.Mock()
        e.traffic = mock.Mock(reported="2000-01", server={}, rules_month=lambda m: rules, out_month=lambda *a: [0, 0])
        with mock.patch.object(tun_mod, "month_key", return_value="2026-12"):
            e._monthly_report(state(rules=[rule("r1", "n1", "block", comment="office")]))
        return e.notifier.report.call_args.args[1]("en")

    def test_monthly_report(self):
        text = self.report({"r1": [1, 2], "_default": [1 << 20, 0], "_default_wg": [0, 2 << 20]})
        lines = [x for x in text.split("\n") if x.startswith("•")]
        self.assertEqual(len(lines), 3)
        self.assertRegex(lines[1], r"\(AmneziaWG\) — ")
        self.assertRegex(lines[2], r"\(WireGuard\) — ")
        one = [x for x in self.report({"_default": [1 << 20, 0]}).split("\n") if x.startswith("•")]
        self.assertEqual(len(one), 1)
        self.assertNotIn("AmneziaWG", one[0])                   # один — как раньше


# ============================================================================================ проверки полей и API
class ChecksTest(unittest.TestCase):
    def rules(self, st, **kw):
        return checks.rules(st, [{"id": "r", "lists": ["n1"], "outbound": "direct", **kw}])[0]

    def test_for_whom(self):
        st = state()
        self.assertNotIn("protos", self.rules(st))
        self.assertNotIn("protos", self.rules(st, protos=["socks", "awg", "wg"]))       # все — «для всех», и для будущих
        self.assertEqual(self.rules(st, protos=["socks", "wg"])["protos"], ["wg", "socks"])
        for bad, key in (([], "err.rule_protos"), (["x"], "err.bad_value"), ("wg", "err.bad_value"), ([1], "err.bad_value")):
            with self.assertRaises(HTTPError) as c:
                self.rules(st, protos=bad)
            self.assertEqual((c.exception.detail.key, c.exception.field), (key, "rule_protos_0"))

    def test_same_id_twice(self):
        got = checks.rules(state(), [{"id": "r", "lists": ["n1"], "outbound": "direct", "protos": ["wg"]},
                                     {"id": "r", "lists": ["n2"], "outbound": "direct"}])
        self.assertEqual(got[0]["id"], "r")
        self.assertNotEqual(got[1]["id"], "r")                  # «для кого» и трафик — по id

    def test_not_in_clients_own_rules(self):
        st = state()
        got = checks.client_policy(st, {"outbound": "inherit", "rules_mode": "custom",
                                        "rules": [{"lists": ["n1"], "outbound": "block", "protos": ["wg"]}]})
        self.assertNotIn("protos", got["rules"][0])


class ApiTest(unittest.TestCase):
    """Сохранение из панели, окно выхода, бот, удаление выхода, адреса."""

    def setUp(self):
        legacy_lists(panel.store)
        self.e = panel.engine
        with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
            self.e.reconcile()
            self.ids = [api_exits.add_upstream(Req({"name": f"S{n}", "config": f"socks5://198.51.100.{n}:1080"}))["id"]
                        for n in (31, 32)]
        self.x, self.y = ("up:" + i for i in self.ids)
        self.st0 = panel.store.snapshot()
        # списки — только страны: общее состояние прогона несёт и списки доменов других тестов без текста (копия их не примет)
        panel.store.mutate(lambda st: (st["routing"].update(default="direct", rules=[]), st["routing"].pop("balance", None),
                                       st.update(lists=[x for x in st["lists"] if x["kind"] == "country"]),
                                       self.on("awg", "wg")(st)))

    def tearDown(self):
        panel.store.mutate(lambda st: st.update(routing=self.st0["routing"], clients=self.st0["clients"],
                                               settings=self.st0["settings"], lists=self.st0["lists"]))
        for i in self.ids:
            if Store.upstream(panel.store.snapshot(), i):
                api_exits.del_upstream(Req({"replace": "direct"}), i)

    @staticmethod
    def on(*ps):
        def fn(st):
            for p in ALL:
                protos.edit(st, p)[protos.switch_key(p)] = p in ps
        return fn

    def defaults(self):
        st = panel.store.snapshot()
        return {p: (protos.own_route(st, p) or {}).get("default") for p in ALL}

    def put(self, **body):
        st = panel.store.snapshot()
        return api_routing.put_routing(Req({"default": st["routing"]["default"], "rules": st["routing"]["rules"], **body}))

    def test_put_routing(self):
        self.put(protos={"wg": {"default": self.x, "balance": {"on": True, "skip": [self.ids[1]]}}})
        self.assertEqual(self.defaults(), {"awg": "direct", "wg": self.x, "socks": None})
        self.put(default=self.y)                                # прежний интерфейс поля не знает — запись цела
        self.assertEqual(self.defaults(), {"awg": self.y, "wg": self.x, "socks": None})
        self.assertEqual(protos.route(panel.store.snapshot(), "wg")["balance"], {"on": True, "skip": [self.ids[1]]})
        self.put(protos={"wg": None})
        self.assertEqual(self.defaults(), {"awg": self.y, "wg": None, "socks": None})
        for bad in ({"awg": {"default": "direct"}}, {"x": None}, [], {"wg": {"default": "up:none"}}, {"wg": "direct"}):
            with self.assertRaises(HTTPError):
                self.put(protos=bad)

    def test_state_has_it(self):
        self.put(protos={"wg": {"default": self.x}}, rules=[{"lists": ["ru"], "outbound": "direct", "protos": ["wg"]}])
        s = api_state._state_view()
        self.assertEqual(s["routing"]["protos"], {"wg": {"default": self.x}})
        self.assertEqual(s["routing"]["rules"][0]["protos"], ["wg"])
        self.assertEqual(set(s["proto_effective"]), set(ALL))
        self.assertNotIn("protos", panel.store.snapshot()["routing"])

    def window(self, default, i=0):
        panel.store.mutate(lambda st: api_exits.apply_exit_routing(st, self.ids[i], {"default": default}, "n"))
        return self.defaults()

    def test_exit_window_list(self):
        """«По умолчанию для клиентов»: отмеченные — через выход, снятые с него — «Напрямую», прочие — как были; тот, кто шёл
        следом за AmneziaWG и не отмечен, остаётся на прежнем."""
        self.assertEqual(self.window(["awg"]), {"awg": self.x, "wg": "direct", "socks": None})
        self.assertEqual(self.window(["wg"]), {"awg": "direct", "wg": self.x, "socks": None})
        self.assertEqual(self.window(["awg"], 1), {"awg": self.y, "wg": self.x, "socks": None})      # другой выход
        self.assertEqual(self.window([], 1), {"awg": "direct", "wg": self.x, "socks": None})
        self.assertEqual(self.window(["awg", "wg"]), {"awg": self.x, "wg": self.x, "socks": None})
        with self.assertRaises(HTTPError):
            self.window(["x"])

    def test_exit_window_both_at_once(self):
        # оба следовали одной записи и оба отмечены — запись одна и осталась
        self.assertEqual(self.window(["awg", "wg"]), {"awg": self.x, "wg": None, "socks": None})

    def test_exit_window_balance(self):
        """Отмечен протокол с балансировкой: она выключается (иначе «По умолчанию» — не этот выход), её выходы остаются; не
        отмеченный с балансировкой не трогается."""
        self.put(balance={"on": True, "skip": []})
        self.window(["wg"])
        st = panel.store.snapshot()
        self.assertEqual(protos.route(st, "wg"), {"default": self.x, "balance": {"on": False, "skip": [], "fb": "direct"}})   # 3.2: и её резерв
        self.assertTrue(protos.route(st, "awg")["balance"]["on"])

    def test_exit_window_single_protocol(self):
        """Включён один WireGuard без своей записи: на экране одна строка — меняется запись AmneziaWG (ей следуют все)."""
        panel.store.mutate(self.on("wg"))
        self.assertEqual(self.window(["wg"]), {"awg": self.x, "wg": None, "socks": None})
        self.assertEqual(self.window([]), {"awg": "direct", "wg": None, "socks": None})
        panel.store.mutate(lambda st: protos.set_route(st, "wg", "block"))
        self.assertEqual(self.window(["wg"]), {"awg": "direct", "wg": self.x, "socks": None})

    def test_exit_window_checkbox(self):
        """Прежняя галочка — у всех протоколов; снята — «Напрямую» там, где был этот выход."""
        panel.store.mutate(lambda st: protos.set_route(st, "wg", "block"))
        self.assertEqual(self.window(True), {"awg": self.x, "wg": self.x, "socks": None})
        panel.store.mutate(lambda st: protos.set_route(st, "wg", self.y))
        self.assertEqual(self.window(False), {"awg": "direct", "wg": self.y, "socks": None})

    def test_list_does_not_join_a_protocol_rule(self):
        """Список, отмеченный в окне выхода, — для всех: в правило «только WireGuard» того же выхода он не попадает."""
        self.put(rules=[{"id": "rw", "lists": ["ru"], "outbound": self.x, "protos": ["wg"]}])
        panel.store.mutate(lambda st: api_exits.apply_exit_routing(st, self.ids[0], {"net_lists": ["ru", "ir"]}, "n"))
        rs = panel.store.snapshot()["routing"]["rules"]
        self.assertTrue([r for r in rs if "ir" in r["lists"] and not r.get("protos")])
        self.assertEqual([r["lists"] for r in rs if r.get("protos")], [["ru"]])     # а его список, тоже отмеченный, — на месте
        self.assertFalse([r for r in rs if r.get("protos") and "ir" in r["lists"]])

    def test_bot_button_is_for_everyone(self):
        self.put(protos={"wg": {"default": self.y, "balance": {"on": True, "skip": []}}})
        api_tg.set_default_outbound(self.x)
        st = panel.store.snapshot()
        self.assertEqual(self.defaults(), {"awg": self.x, "wg": self.x, "socks": None})
        self.assertFalse(protos.route(st, "wg")["balance"]["on"])

    def test_delete_exit(self):
        self.put(protos={"wg": {"default": self.x, "balance": {"on": True, "skip": self.ids}}})
        api_exits.del_upstream(Req({"replace": self.y}), self.ids[0])
        st = panel.store.snapshot()
        self.assertEqual(protos.route(st, "wg"), {"default": self.y, "balance": {"on": True, "skip": [self.ids[1]]}})
        self.assertNotIn(self.ids[0], json.dumps(st))

    def test_make_default(self):
        self.put(protos={"wg": {"default": "block"}}, default=self.y)
        with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
            i = api_exits.add_upstream(Req({"name": "new", "config": "socks5://198.51.100.40:1080", "make_default": True}))["id"]
        self.ids.append(i)
        self.assertEqual(self.defaults(), {"awg": self.y, "wg": "up:" + i, "socks": None})

    def test_address_window(self):
        """Окно исходящего адреса: общее «Напрямую» уже с этого адреса (основной AmneziaWG) — сохранение ничего не меняет; место
        WireGuard, отмеченное на чужом адресе, становится «Напрямую — адрес»."""
        def fn(st):
            st["settings"].update(out_hosts=[A1], out_main=A1)
            protos.edit(st, "wg").update(out_hosts=[A2], out_main=A2)
            st["routing"].update(default="direct", rules=[rule("q", "ru", "direct")])
            protos.set_route(st, "wg", "direct")
        panel.store.mutate(fn)
        at = {d["key"]: d["addr"] for d in api_addrs.addr_places(None)["direct"]}
        self.assertEqual((at["default"], at["default@wg"], at["rule:q:outbound"]), (A1, A2, A1))
        api_addrs.put_addr_out(Req({"addr": A1, "direct": ["default", "rule:q:outbound"], "exits": []}))
        st = panel.store.snapshot()
        self.assertEqual((st["routing"]["default"], st["routing"]["rules"][0]["outbound"]), ("direct", "direct"))
        api_addrs.put_addr_out(Req({"addr": A1, "direct": ["default", "rule:q:outbound", "default@wg"], "exits": []}))
        self.assertEqual(self.defaults()["wg"], "direct@" + A1)
        api_addrs.put_addr_out(Req({"addr": A2, "direct": ["default@wg"], "exits": []}))
        self.assertEqual(self.defaults()["wg"], "direct")       # его основной — просто «Напрямую»

    def test_backup_round_trip(self):
        self.put(protos={"wg": {"default": self.x, "balance": {"on": True, "skip": []}}},
                 rules=[{"id": "rw", "lists": ["ru"], "outbound": "direct", "protos": ["wg"]},
                        {"id": "rb", "lists": ["ir"], "outbound": self.x, "protos": ["awg", "wg"]}])
        b = backup.make_backup()["state"]
        self.assertFalse(b["routing"]["rules"][0]["enabled"])   # в файле копии — как поймёт прежний выпуск
        got = backup.clean_backup_state(json.loads(json.dumps(b)))
        self.assertEqual([(r["id"], r.get("protos"), r["enabled"]) for r in got["routing"]["rules"]],
                         [("rw", ["wg"], True), ("rb", ["awg", "wg"], True)])
        self.assertEqual(protos.route(got, "wg"), {"default": self.x, "balance": {"on": True, "skip": []}})
        self.assertNotIn("rule_protos", got["settings"])
        # выхода нет: его удалили в 1.26.0, который об этой записи не знает (Щ2.01), — «Блокировать», а не отказ всей копии
        b["settings"].setdefault("socks", {})["route"] = {"default": "up:none"}
        self.assertEqual(protos.route(backup.clean_backup_state(json.loads(json.dumps(b))), "socks"), {"default": "block"})
        for p, v in (("wg", {"default": "none"}), ("wg", "x"), ("socks", {"default": "inherit"})):
            bad = json.loads(json.dumps(b))
            bad["settings"].setdefault(p, {})["route"] = v
            with self.assertRaises(HTTPError):
                backup.clean_backup_state(bad)

    def test_old_backup_has_no_records(self):
        """Копия прежнего выпуска (С16): записей нет — WireGuard и SOCKS5 идут туда же, куда AmneziaWG из копии."""
        b = backup.make_backup()["state"]
        b["routing"]["default"] = self.x
        b["settings"].pop("wg", None)
        got = backup.clean_backup_state(b)
        self.assertEqual([protos.route(got, p)["default"] for p in ALL], [self.x] * 3)

    def test_client_effective_by_protocol(self):
        self.put(protos={"wg": {"default": "block"}})
        with mock.patch.object(self.e, "clients", [{"public_key": "PKW", "ip": "10.8.2.9", "proto": "wg", "name": "w"},
                                                  {"public_key": "PKA", "ip": "10.8.1.9", "proto": "awg", "name": "a"}]):
            rows = {c["public_key"]: c for c in api_state._state_view()["clients"]}
        self.assertEqual((rows["PKW"]["default"], rows["PKW"]["effective"]), ("block", "block"))
        self.assertEqual(rows["PKA"]["effective"], "direct")


if __name__ == "__main__":
    unittest.main()

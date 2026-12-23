"""1.27.0, этап 3.2, часть 3а: клиент из нескольких устройств (#88) — модель и хранение (app/groups.py), вид на диске для 1.26.0, копии,
API и срок с лимитом на клиента. Каждое устройство идёт выходом и правилами своего клиента; номер клиента «c_…» прежнему выпуску не
попадает никуда, кроме своей записи; откат на настоящий 1.26.0 (AWGR_PREV_SRC) и возвращение не теряют ни лимита, ни правил. Каждая
защита — тестом, который краснеет при её поломке."""
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import awgserver, checks, config, groups, limits, lists, panel, protos, socksbox, srcaddr, store, users  # noqa: E402
from app.api import backup, clients as api, routing as api_routing, state as api_state, telegram as api_tg  # noqa: E402
from app.traffic import Traffic, month_key  # noqa: E402
from app.web import HTTPError  # noqa: E402

import test_v127_backup as tb  # noqa: E402
import test_v127_s31b as sb  # noqa: E402
import test_v127_socks2 as s2  # noqa: E402
import test_v127_wg as tw  # noqa: E402

Req = sb.Req
CID = "c_ab12cd"
K = [tb.key() for _ in range(6)]
MK = month_key()


def rule(rid="r1", lid="n1", out="up:u1", **kw):
    return {"id": rid, "lists": [lid], "outbound": out, "enabled": True, "comment": "", **kw}


def two(**kw):
    """Состояние в памяти: клиент Иван — телефон (K0) и роутер (K1); K2 — обычный клиент."""
    st = {**json.loads(json.dumps(store.DEFAULT_STATE)), "upgraded": list(store.UPGRADES)}
    st["upstreams"] = [{"id": f"u{n}", "num": n, "name": f"x{n}", "enabled": True, "fallback": "block",
                        "config": f"socks5://198.51.100.{n}:1080"} for n in (1, 2)]
    st["lists"] = [{"id": "n1", "kind": "custom", "name": "n1", "source": "1.2.3.0/24"}, {"id": "d1", "kind": "domains", "name": "d1", "source": "",
                                                                                          "text": "0" * 16}]
    st["groups"] = {CID: {"name": "Иван", "created": 5.0}}
    st["devices"] = {K[0]: {"of": CID, "name": "Телефон"}, K[1]: {"of": CID, "name": "Роутер"}}
    st["clients"] = {CID: {"outbound": "up:u1", "rules_mode": "custom", "rules": [rule(quota=5, quota_action="block")], "note": "n",
                           "name": "Иван"},
                     K[2]: {"outbound": "direct", "rules_mode": "inherit", "rules": [], "note": "", "name": "Анна"}}
    st["limits"] = {CID: {"expires": None, "quota": 100, "period": "month", "auto_off": None, "rate_down": 50.0}}
    st["shares"] = {"t" * 24: {"pk": CID, "created": 1.0}, "a" * 24: {"pk": K[2], "created": 1.0}}
    st["keys"] = {k: tb.key() for k in K[:3]}
    st.update(kw)
    return st


def disk(st):
    return json.loads(json.dumps(store.to_disk(copy.deepcopy(st))))


def back(d):
    return store.from_disk(json.loads(json.dumps(d)))


# ============================================================================================ на диске
class DiskTest(unittest.TestCase):
    def test_no_such_clients_nothing_new(self):
        st = two()
        st.pop("groups"), st.pop("devices")
        st["clients"].pop(CID), st["limits"].pop(CID), st["shares"].pop("t" * 24)
        self.assertIs(groups.to_disk(st), st)
        d = disk({**st, "groups": {}, "devices": {}})                   # пустые — тоже не на диск
        self.assertEqual([k for k in ("groups", "devices") if k in d], [])
        self.assertEqual(back(d), st)

    def test_every_device_is_a_client_there(self):
        d = disk(two())
        for k, name in ((K[0], "Иван · Телефон"), (K[1], "Иван · Роутер")):
            self.assertEqual((d["clients"][k]["outbound"], d["clients"][k]["rules"][0]["outbound"], d["clients"][k]["name"]), ("up:u1", "up:u1", name))
            self.assertEqual((d["limits"][k]["quota"], d["limits"][k]["rate_down"]), (100, 50.0))
        self.assertEqual(d["shares"]["t" * 24]["pk"], K[0])             # там у ссылки — одно устройство
        self.assertNotIn("devices", d)

    def test_the_number_is_only_in_its_own_record(self):
        """1.26.0 отказывает во всей копии, где среди clients стоит не ключ."""
        d = disk(two())
        self.assertNotIn(CID, json.dumps({k: v for k, v in d.items() if k != "groups"}))

    def test_there_and_back(self):
        st = two()
        st["devices"][K[0]].update(off=True, base={"total": [5, 6], "month": MK, "m": [1, 2]})
        st["devices"][K[1]]["wait"] = True
        st["groups"][CID]["off"] = True
        # «Напрямую — адрес», свой DNS с шифрованием, обратный выход в балансировке правила: в копии правил каждого — как у всех
        rev = "[Interface]\nPrivateKey = " + "a" * 42 + "A=\nAddress = 10.98.6.2/32\nListenPort = 51936\n\n[Peer]\nPublicKey = " + "b" * 42 + "E=\nAllowedIPs = 0.0.0.0/0\n"
        st["upstreams"].append({"id": "u3", "num": 3, "name": "rev", "enabled": True, "fallback": "direct", "config": rev})
        st["settings"].update(out_hosts=["198.51.100.7"])
        st["clients"][CID].update(outbound="direct@198.51.100.7", rules=[
            rule("r1", balance=["u1", "u3"], balance_fb="direct"), rule("r2", "d1", "up:u2", dns=["https://dns.example/q", "9.9.9.9"])])
        d = disk(st)
        for k in K[:2]:
            c = d["clients"][k]
            self.assertEqual((c["outbound"], c["outbound_src"], c["rules"][0]["balance_fb"], c["rules"][1]["dns"]),
                             ("direct", "198.51.100.7", "block", ["9.9.9.9"]))
        self.assertEqual(back(d), st)

    def test_the_state_in_memory_is_not_touched(self):
        st, want = two(), two()
        want["keys"] = st["keys"]
        store.to_disk(st)
        self.assertEqual(st, want)

    def test_out_of_the_limit_stays_out(self):
        """1.26.0 считает трафик одного устройства — под лимитом — и включила бы его по отметке «лимит»."""
        st = two()
        st["limits"][CID].update(auto_off="quota:" + MK, quota_done=MK)
        d = disk(st)
        self.assertEqual([d["limits"][k]["auto_off"] for k in K[:2]], [None, None])
        self.assertEqual(d["limits"][K[0]]["quota_done"], MK)
        self.assertEqual(back(d)["limits"][CID]["auto_off"], "quota:" + MK)
        st["limits"][CID].update(auto_off="exp", expires=5)             # срок там действует сам: продлят — включится
        self.assertEqual(disk(st)["limits"][K[0]]["auto_off"], "exp")


class CameBackTest(unittest.TestCase):
    """Что поменяли в 1.26.0 — по отпечатку записанного."""

    def test_changed_one_leaves_with_it(self):
        d = disk(two(devices={k: {"of": CID, "name": n} for k, n in zip(K[:2] + K[3:4], ("Телефон", "Роутер", "ТВ"))}))
        d["keys"][K[3]] = tb.key()
        d["clients"][K[0]]["outbound"] = "direct"
        st = back(d)
        self.assertEqual(st["clients"][K[0]]["outbound"], "direct")
        self.assertEqual(st["limits"][K[0]]["quota"], 100)              # лимит — с ним: не потерян
        self.assertEqual([sorted(st["devices"]), st["clients"][CID]["outbound"]], [sorted([K[1], K[3]]), "up:u1"])
        self.assertNotIn(K[1], st["clients"])

    def test_each_kind_of_change_counts(self):
        for path, v in ((("clients", "note"), "z"), (("clients", "rules_mode"), "inherit"), (("limits", "quota"), 7), (("limits", "expires"), 9),
                        (("limits", "period"), "total"), (("limits", "rate_down"), 1.0), (("limits", "rate_up"), 1.0)):
            d = disk(two())
            d[path[0]][K[1]][path[1]] = v
            self.assertEqual(list(back(d)["devices"]), [K[0]], path)
        d = disk(two())
        d["clients"][K[1]]["rules"][0]["enabled"] = False
        self.assertEqual(list(back(d)["devices"]), [K[0]])

    def test_marks_are_not_changes(self):
        """Отметки прежний выпуск пишет сам: предупреждение о лимите, лимит правила, «отключён по лимиту»."""
        d = disk(two())
        d["limits"][K[0]].update(quota_warned=MK, quota_done=MK, auto_off="quota:" + MK, exp_warned=5, exp_done=None)
        d["clients"][K[0]]["rules"][0].update(quota_hit=MK, quota_warned=MK)
        d["clients"][K[1]]["name"] = "renamed"
        st = back(d)
        self.assertEqual(sorted(st["devices"]), sorted(K[:2]))
        self.assertEqual(st["limits"][CID]["auto_off"], None)

    def test_the_same_change_of_all_is_the_clients(self):
        """Выход удалили и заменили: у всех устройств — одно и то же, клиент остаётся целым."""
        st = two()
        st["limits"][CID].update(auto_off="quota:" + MK)
        d = disk(st)
        for k in K[:2]:
            d["clients"][k].update(outbound="up:u2", rules=[rule(out="up:u2", quota=5, quota_action="block")])
        got = back(d)
        self.assertEqual((sorted(got["devices"]), got["clients"][CID]["outbound"], got["clients"][CID]["name"]), (sorted(K[:2]), "up:u2", "Иван"))
        self.assertEqual(got["limits"][CID]["auto_off"], "quota:" + MK)          # лимит не меняли — исчерпавший остаётся отключённым
        for k in K[:2]:
            d["limits"][k]["quota"] = 500
        self.assertEqual((back(d)["limits"][CID]["quota"], back(d)["limits"][CID]["auto_off"]), (500, None))

    def test_deleted_there(self):
        d = disk(two())
        for k in ("clients", "limits", "keys"):
            d[k].pop(K[0])
        st = back(d)
        self.assertEqual(list(st["devices"]), [K[1]])                   # один остался — соберёт проход (sync_devices)
        self.assertEqual(st["clients"][CID]["outbound"], "up:u1")

    def test_deleted_there_with_nothing_of_its_own(self):
        """Клиент «как у всех» без лимита: записей у устройств там нет, и удалённое видно только по ключу."""
        st = two()
        st["clients"].pop(CID), st["limits"].pop(CID)
        d = disk(st)
        d["keys"].pop(K[0])
        self.assertEqual(list(back(d)["devices"]), [K[1]])

    def test_each_changed_its_own_way(self):
        d = disk(two())
        d["clients"][K[0]]["outbound"], d["clients"][K[1]]["outbound"] = "direct", "block"
        st = back(d)
        self.assertFalse({"groups", "devices"} & st.keys())
        self.assertEqual([st["clients"][k]["outbound"] for k in K[:2]], ["direct", "block"])
        self.assertEqual(st["shares"]["t" * 24]["pk"], K[0])

    def test_a_socks_user_has_no_key(self):
        st = two()
        st["keys"].pop(K[1])
        self.assertEqual(sorted(back(disk(st))["devices"]), sorted(K[:2]))

    def test_links_given_out_there(self):
        """Ссылка, выданная там на одно устройство, не должна открыть конфиги всех."""
        d = disk(two())
        d["shares"]["n" * 24] = {"pk": K[1], "created": 9.0}
        st = back(d)
        self.assertEqual({t: s["pk"] for t, s in st["shares"].items()}, {"t" * 24: CID, "a" * 24: K[2]})
        d["shares"].pop("t" * 24)                                       # отозвали там — отозвана
        self.assertEqual(list(back(d)["shares"]), ["a" * 24])

    def test_broken_record_no_one_goes_past_his_exit(self):
        for spoil in (lambda g: g[CID].update(devs=[]), lambda g: g.update({"x": g.pop(CID)}), lambda g: g[CID].pop("name"),
                      lambda g: g[CID]["devs"].update(bad={}), lambda g: g[CID].update(client=[])):
            d = disk(two())
            spoil(d["groups"])
            st = back(d)
            self.assertFalse({"groups", "devices"} & st.keys())
            self.assertEqual([st["clients"][k]["outbound"] for k in K[:2]], ["up:u1"] * 2)
            self.assertEqual([st["limits"][k]["quota"] for k in K[:2]], [100, 100])

    def test_one_key_in_two_clients(self):
        d = disk(two())
        d["groups"]["c_zz"] = copy.deepcopy(d["groups"][CID])
        self.assertEqual({v["of"] for v in back(d)["devices"].values()}, {CID})


class RealPreviousReleaseTest(unittest.TestCase):
    """Настоящий 1.26.0 на файле и на копии этой версии (AWGR_PREV_SRC)."""

    DRIVER = """
import json, sys
sys.path.insert(0, sys.argv[1])
from unittest import mock
from app import lists, panel
from app.api import clients, exits
R = lambda b: type("R", (), {"json": lambda s, *a: b})()
A, B, C, D = sys.argv[2:6]
with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
    st = panel.store.snapshot()
    seen = {k: [st["clients"][k]["outbound"], st["limits"][k]["quota"], st["limits"][k].get("auto_off")] for k in (A, B, C, D)}
    ways = {k: panel.engine.policy_for(st, k)["default"] for k in (A, B, C, D)}
    clients.put_client(R({"outbound": "block", "rules_mode": "inherit"}), A)
    exits.del_upstream(R({"replace": "up:u2"}), "u1")
print(json.dumps({"seen": seen, "ways": ways, "groups": sorted(panel.store.snapshot().get("groups") or {})}))
"""

    def src(self):
        src = os.environ.get("AWGR_PREV_SRC")
        if not src:
            if os.environ.get("AWGR_TEST_PREV") == "1":
                self.fail("AWGR_PREV_SRC is not set: the previous release's code is needed")
            self.skipTest("AWGR_PREV_SRC: the previous release's code (git archive v<previous>)")
        return os.path.abspath(src)

    def test_forward_back_and_forward(self):
        src, d = self.src(), tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        st = two()
        st["lists"].pop()
        # у Ивана телефон, роутер и ТВ; у Анны — два устройства, лимит исчерпан
        st["devices"][K[3]] = {"of": CID, "name": "ТВ"}
        st["keys"].update({k: tb.key() for k in K[3:6]})
        st["groups"]["c_anna"] = {"name": "Анна", "created": 6.0, "off": True}
        st["devices"].update({K[4]: {"of": "c_anna", "name": "Анна"}, K[5]: {"of": "c_anna", "name": "Ноутбук"}})
        st["clients"]["c_anna"] = {"outbound": "up:u2", "rules_mode": "inherit", "rules": [], "note": "", "name": "Анна"}
        st["limits"]["c_anna"] = {"expires": None, "quota": 50, "period": "month", "auto_off": "quota:" + MK, "quota_done": MK}
        p = os.path.join(d, "state.json")
        store.Store(p).mutate(lambda s: (s.clear(), s.update(copy.deepcopy(st))))
        r = subprocess.run([sys.executable, "-c", self.DRIVER, src, K[0], K[1], K[4], K[5]], capture_output=True, text=True, cwd=d, timeout=120,
                           env={**os.environ, "DATA_DIR": d, "DRY_RUN": "1", "PANEL_PASSWORD": "prev-test", "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        out = json.loads(r.stdout.strip().splitlines()[-1])
        # там каждое — своим выходом и с лимитом; исчерпавшие включиться сами не могут
        self.assertEqual(out["seen"], {K[0]: ["up:u1", 100, None], K[1]: ["up:u1", 100, None], K[4]: ["up:u2", 50, None], K[5]: ["up:u2", 50, None]})
        self.assertEqual(out["ways"], {K[0]: "up:u1", K[1]: "up:u1", K[4]: "up:u2", K[5]: "up:u2"})
        self.assertEqual(out["groups"], sorted([CID, "c_anna"]))         # незнакомое он хранит
        got = store.Store(p).snapshot()
        # телефон там закрыли — он теперь отдельный клиент; выход Ивана там заменили: у остальных разное с телефоном — каждое само по себе
        self.assertEqual(got["clients"][K[0]]["outbound"], "block")
        self.assertEqual({k: groups.rec(got, k)["outbound"] for k in (K[1], K[3])}, dict.fromkeys((K[1], K[3]), "up:u2"))
        self.assertEqual({groups.limit(got, k)["quota"] for k in K[:2] + K[3:4]}, {100})
        # Анну там не трогали: снова один клиент, отключённый по лимиту
        self.assertEqual((groups.members(got, "c_anna"), got["groups"]["c_anna"]["off"], got["limits"]["c_anna"]["auto_off"]),
                         (K[4:6], True, "quota:" + MK))
        self.assertEqual(got["clients"]["c_anna"]["outbound"], "up:u2")


class PrevBackupTest(tb.Base):
    """Копия с клиентами из устройств: в 1.26.0 — отдельные клиенты с теми же правилами и лимитом; здесь — как было."""

    def make(self):
        self.restore(tb.old_backup(), server=True, server_wg=False)
        pks = [p.public_key for p in awgserver.parse(self.t.read_file(self.t.conf_path)).peers][:2]
        self.assertEqual(len(pks), 2)
        uid = panel.store.snapshot()["upstreams"][0]["id"]

        def fn(st):
            for k in ("clients", "limits"):
                for pk in pks:
                    st[k].pop(pk, None)
            cid = groups.make(st, pks[0], "Иван", "Телефон")
            groups.add(st, cid, pks[1], "Роутер", off=True)
            st["groups"][cid]["off"] = True
            st["clients"][cid] = {"outbound": "up:" + uid, "rules_mode": "inherit", "rules": [], "note": "", "name": "Иван"}
            st["limits"][cid] = {"expires": None, "quota": 9 * limits.GB, "period": "month", "auto_off": None}
            return cid
        return pks, "up:" + uid, panel.store.mutate(fn)

    def test_here(self):
        pks, up, cid = self.make()
        b = json.loads(json.dumps(backup.make_backup()))
        want = {k: panel.store.snapshot()[k] for k in ("groups", "devices")}
        panel.store.mutate(lambda st: [st.pop(k) for k in ("groups", "devices")] and st["clients"].clear())
        self.restore(b, server=False, server_wg=False)
        st = panel.store.snapshot()
        self.assertEqual({k: st[k] for k in want}, want)
        self.assertEqual((st["clients"][cid]["outbound"], st["limits"][cid]["quota"]), (up, 9 * limits.GB))
        self.assertFalse(set(pks) & (set(st["clients"]) | set(st["limits"])))

    def test_in_the_previous_release(self):
        src = os.environ.get("AWGR_PREV_SRC")
        if not src:
            if os.environ.get("AWGR_TEST_PREV") == "1":
                self.fail("AWGR_PREV_SRC is not set: the previous release's code is needed")
            self.skipTest("AWGR_PREV_SRC: the previous release's code (git archive v<previous>)")
        pks, up, cid = self.make()
        self.t.kind = self.kind0
        b = backup.make_backup()
        work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, work, True)
        with open(os.path.join(work, "backup.json"), "w") as f:
            json.dump(b, f)
        env = {**os.environ, "DATA_DIR": os.path.join(work, "data"), "DRY_RUN": "1", "PANEL_PASSWORD": "prev-test", "PYTHONDONTWRITEBYTECODE": "1"}
        p = subprocess.run([sys.executable, "-I", "-c", tb.PrevReleaseTest.DRIVER, os.path.abspath(src), os.path.join(work, "backup.json")],
                           env=env, capture_output=True, text=True, timeout=300, cwd=work)
        self.assertEqual(p.returncode, 0, p.stderr[-3000:])
        st = json.loads(p.stdout.strip().splitlines()[-1])["state"]
        self.assertNotIn("groups", st)
        for pk in pks:
            self.assertEqual((st["clients"][pk]["outbound"], st["limits"][pk]["quota"]), (up, 9 * limits.GB))

    def refused(self, spoil, field):
        b = json.loads(json.dumps(backup.make_backup()))
        spoil(b["state"])
        with self.assertRaises(HTTPError) as c:
            backup.clean_backup_state(b["state"])
        self.assertEqual((c.exception.detail.key, c.exception.detail.p["field"]), ("err.backup_field", field))

    def test_bad_records_are_named(self):
        pks, _, cid = self.make()
        f = f"groups.{cid}"
        for spoil, field in ((lambda s: s.update(groups=[]), "groups"),
                             (lambda s: s["groups"].update({"c_": s["groups"].pop(cid)}), "groups.c_"),
                             (lambda s: s["groups"][cid].update(name=""), f + ".name"),
                             (lambda s: s["groups"][cid].update(off="no"), f),
                             (lambda s: s["groups"].update(c_two=copy.deepcopy(s["groups"][cid])), "groups.c_two.devs"),
                             (lambda s: s["groups"][cid]["devs"].update({"x": {}}), f + ".devs"),
                             (lambda s: s["groups"][cid]["devs"][pks[0]].update(name="я" * 500), f + ".devs"),
                             (lambda s: s["groups"][cid]["devs"][pks[0]].update(off="no"), f + ".devs"),
                             (lambda s: s["groups"][cid]["devs"][pks[0]].update(base={"total": [-1, 0]}), f + ".devs.base"),
                             # правила и лимит клиента из устройств — той же проверкой, что у всех
                             (lambda s: s["groups"][cid]["client"].update(outbound="up:gone"), "clients." + cid),
                             (lambda s: s["groups"][cid]["limits"].update(rate_down="fast"), f"limits.{cid}.rate_down")):
            self.refused(spoil, field)

    def test_a_number_without_its_record_is_refused(self):
        self.make()
        self.refused(lambda s: s["clients"].update(c_xx={"outbound": "inherit"}), "clients.c_xx")


# ============================================================================================ движок
class PolicyTest(unittest.TestCase):
    """Каждое устройство — выходом и правилами своего клиента, и имена (DNS), и правила ядра, и посредник: все берут policy_for."""

    def st(self, cp=None, **kw):
        st = sb.state("direct", wg="up:u3", **kw)
        st["groups"], st["devices"] = {CID: {"name": "Иван"}}, {k: {"of": CID} for k in ("a5", "w5", "s5")}
        st["clients"][CID] = cp or {"outbound": "up:u2", "rules_mode": "custom", "rules": [rule("own", "n1", "block")]}
        return st

    def test_the_clients_exit_and_rules_for_every_protocol(self):
        e, st = sb.engine(), self.st(rules=[sb.rule("r1", "n2", "up:u1")])
        gp, cps = e._policies(st)
        for k in ("a5", "w5", "s5"):
            pol = sb.policy_of(cps, gp, k)
            self.assertEqual((pol["default"], pol["rules"]), (2, [(["n1"], "block")]), k)
            self.assertEqual(e.default_out(st, k), "up:u2")
        self.assertEqual((sb.policy_of(cps, gp, "a6")["default"], sb.policy_of(cps, gp, "w6")["default"]), ("direct", 3))

    def test_blocked_client_blocks_all_his_devices(self):
        e, st = sb.engine(), self.st({"outbound": "block"})
        gp, cps = e._policies(st)
        self.assertEqual([sb.policy_of(cps, gp, k)["default"] for k in ("a5", "w5", "s5")], ["block"] * 3)

    def test_balanced_rule_of_the_client(self):
        """Своё правило клиента с балансировкой: у каждого устройства выход есть — не резерв и не «Напрямую»."""
        r = rule("own", "n1", "up:u1", balance=["u1", "u2"], balance_fb="direct")
        e, st = sb.engine(), self.st({"outbound": "inherit", "rules_mode": "custom", "rules": [r]})
        e._balance_rules(st, 1.0)
        self.assertEqual(list(e.rbal_plan), [f"{CID}|own"])
        self.assertEqual(sorted(e.rbal_plan[f"{CID}|own"]), ["a5", "s5", "w5"])
        for k in ("a5", "w5", "s5"):
            self.assertIn(e.rule_out(st, r, k, True)[0], ("up:u1", "up:u2"))

    def test_speed_and_limit_of_an_own_rule_are_one(self):
        r = rule("own", "n1", "up:u1", rate_down=5.0, quota=100, quota_action="block")
        e, st = sb.engine(), self.st({"outbound": "inherit", "rules_mode": "custom", "rules": [r]})
        spent = {"a5": 40, "w5": 40, CID: 30}
        e.traffic.client_rules = lambda pk: {"own": [spent.get(pk, 0), 0]}
        self.assertEqual(list(e.rule_limits(st)), [f"{CID}|own"])
        gp, cps = e._policies(st)
        self.assertEqual({tuple(cps[sb.IPS[k]]["lims"]) for k in ("a5", "w5", "s5")}, {(0,)})
        # лимит правила — на все устройства вместе, и то, что потратило удалённое
        self.assertEqual({e.rule_out(st, r, k, True)[0] for k in ("a5", "w5", "s5")}, {"block"})
        spent.pop(CID)
        self.assertEqual({e.rule_out(st, r, k, True)[0] for k in ("a5", "w5", "s5")}, {"up:u1"})

    def test_a_new_exit_cuts_every_device(self):
        e, st = sb.engine(), self.st()
        new = copy.deepcopy(st)
        new["clients"][CID]["outbound"] = "up:u1"
        e.trigger = mock.Mock()
        self.assertTrue(e.note_change(st, new))
        self.assertEqual(sorted(e._drops), sorted(sb.IPS[k] for k in ("a5", "w5", "s5")))

    def test_addresses_of_a_client_of_two_protocols(self):
        """«Напрямую — адрес» складывается в «Напрямую», только когда он основной у протоколов всех устройств клиента."""
        st = self.st({"outbound": "direct@198.51.100.7", "rules": []}, out_hosts=["198.51.100.7"], out_main="198.51.100.7")
        of = {"a5": "awg", "w5": "wg", "s5": "socks"}.get
        ps = next(ps for o, f, _, ps in srcaddr.proto_slots(st, of) if o is st["clients"][CID])
        self.assertEqual(ps, ("awg", "wg", "socks"))
        self.assertEqual(srcaddr.place_protos(st, f"client:{CID}", of), ["awg", "wg", "socks"])
        self.assertEqual(srcaddr.fold(st, "direct@198.51.100.7", ps), "direct@198.51.100.7")
        self.assertEqual(srcaddr.fold(st, "direct@198.51.100.7", ("awg",)), "direct")


# ============================================================================================ трафик
class TrafficTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.t = Traffic(os.path.join(d, "traffic.json"))
        self.t.data = {k: {"total": [n, 0], "months": {"2020-01": [n // 2, 0], MK: [n // 2, 0]}, "last": [7, 7],
                           "by_out": {MK: {"up:u1": [n, 0]}}, "by_rule": {MK: {"r1": [n, 0]}}} for k, n in ((K[0], 100), (K[1], 40))}
        self.st = {"devices": {K[0]: {"of": CID}}, "groups": {CID: {"name": "x"}}}

    def test_only_what_came_after_the_move(self):
        base = self.t.join(K[1])
        self.assertEqual(base, {"total": [40, 0], "month": MK, "m": [20, 0]})
        self.st["devices"][K[1]] = {"of": CID, "base": base}
        self.assertEqual(groups.usage(self.st, self.t, CID), ([50, 0], [100, 0]))
        self.assertEqual(self.t.client_rules(K[1]), {})                 # у прежнего хозяина правила могли быть с теми же id
        self.t.data[K[1]]["total"], self.t.data[K[1]]["months"][MK] = [45, 0], [25, 0]
        self.assertEqual(groups.used(self.st, self.t, CID, "month"), 55)
        self.assertEqual(groups.used(self.st, self.t, CID, "total"), 105)
        v = groups.view(self.st, self.t, CID)
        self.assertEqual((v["month_rx"], v["total_rx"], v["history"]), (55, 105, [["2020-01", 50, 0], [MK, 55, 0]]))

    def test_last_month_base_is_not_taken_from_this_month(self):
        self.st["devices"][K[1]] = {"of": CID, "base": {"total": [30, 0], "month": "2020-01", "m": [20, 0]}}
        self.assertEqual(groups.usage(self.st, self.t, CID), ([70, 0], [110, 0]))

    def test_what_a_gone_device_spent_stays(self):
        """Иначе лимит обнулялся бы удалением и созданием заново."""
        base = {"total": [30, 0], "month": MK, "m": [15, 0]}
        self.t.leave(K[1], CID, base)
        self.assertEqual(self.t.data[CID]["total"], [10, 0])
        self.assertEqual(self.t.data[CID]["months"], {MK: [5, 0]})
        self.assertEqual((self.t.total(K[1]), self.t.data[K[1]]["last"]), ([0, 0], [7, 7]))      # точка отсчёта — прежняя
        self.assertEqual(groups.used(self.st, self.t, CID, "month"), 55)
        self.assertEqual(groups.rules_used(self.st, self.t, CID), {"r1": [140, 0]})

    def test_the_last_one_takes_the_account(self):
        self.t.leave(K[1], CID)
        self.t.settle(CID, K[0], {"total": [60, 0], "month": MK, "m": [20, 0]})
        self.assertNotIn(CID, self.t.data)
        self.assertEqual((self.t.total(K[0]), self.t.month(K[0])), ([80, 0], [50, 0]))


# ============================================================================================ серверы, API, проход
class Server(unittest.TestCase):
    """Демо-панель с тремя серверами: AmneziaWG — её, WireGuard и SOCKS5 — на временных папках."""

    def setUp(self):
        self.e = e = panel.engine
        if e.target is None:
            with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")):
                e.reconcile()
        self.st0, self.tr0 = panel.store.snapshot(), e.traffic.export()
        t = e.target
        self.files0 = {p: t.read_file(p) for p in (t.conf_path, t.clients_table_path)}
        self.d, self.hd = tempfile.mkdtemp(), tempfile.mkdtemp()
        for d in (self.d, self.hd):
            self.addCleanup(shutil.rmtree, d, True)
        for p in (mock.patch.object(config, "HOST_ROOT", ""), mock.patch.object(e, "notifier"), mock.patch.object(e, "trigger"),
                  mock.patch.object(socksbox, "control", return_value={"ok": True}),
                  mock.patch.object(api, "READY_SECS", 0)):         # проход здесь запускают сами — ждать его в ответе некому
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.back)
        self.wg = tw.FakeWgFiles(self.d)
        with open(os.path.join(self.hd, socksbox.CONF_NAME), "w") as f:
            f.write(s2.SCONF)
        with open(os.path.join(self.hd, socksbox.TABLE_NAME), "w") as f:
            f.write("[]")
        socksbox.sync_program(self.hd, socksbox.program_config(self.hd, awgserver.parse(s2.SCONF), s2.DNS, {"internet": True, "local": False}, s2.OWN))
        t.wg = self.wg
        t.socks, t.socks_net, t.socks_files = s2.FakeSocks(self.hd), s2.NET, socksbox.files(self.hd)
        panel.store.mutate(lambda st: st["upstreams"].extend([] if any(u["id"] == "uz1" for u in st["upstreams"]) else [
            {"id": "uz1", "num": store.Store.free_num(st), "name": "Z1", "enabled": True, "fallback": "block", "config": "socks5://198.51.100.1:1080"}]))
        self.events = []
        p = mock.patch.object(e, "event", side_effect=lambda k, m: self.events.append(m))
        p.start()
        self.addCleanup(p.stop)
        e.clients = e.srv.list_clients(t)

    def back(self):
        t = self.e.target
        for a in ("wg", "socks", "socks_net", "socks_files"):
            t.__dict__.pop(a, None)
        for p, text in self.files0.items():
            t.write_file(p, text)
        panel.store.mutate(lambda st: (st.clear(), st.update(self.st0)))
        self.e.traffic.replace(self.tr0)
        self.e.clients = self.e.srv.list_clients(t)
        self.e._drops, self.e._drops_sni = {}, {}

    # --- помощники
    def st(self):
        return panel.store.snapshot()

    def dev(self, pk):
        return next((c for c in self.e.srv.list_clients(self.e.target) if c["public_key"] == pk), None)

    def on(self, *pks):
        return [self.dev(pk)["enabled"] for pk in pks]

    def add(self, name="Иван", *devs):
        return api.add_user(Req({"name": name, "devices": [{"name": n, "proto": p} for n, p in devs]} if devs else {"name": name}))

    def ivan(self, out=None):
        """Иван: телефон (AmneziaWG), роутер (WireGuard), браузер (SOCKS5)."""
        r = self.add("Иван", ("Телефон", "awg"), ("Роутер", "wg"), ("Браузер", "socks"))
        if out:
            api.put_client(Req({"outbound": out}), r["client"])
        return r["client"], [d["public_key"] for d in r["devices"]]

    def key(self, fn, *a):
        with self.assertRaises(HTTPError) as c:
            fn(*a)
        return c.exception.detail.key, c.exception.field

    def spend(self, pk, n):
        d = self.e.traffic.data.setdefault(pk, {"total": [0, 0], "months": {}, "last": None})
        d["total"] = [d["total"][0] + n, 0]
        d["months"][MK] = [d["months"].get(MK, [0, 0])[0] + n, 0]


class AddTest(Server):
    def test_one_device_is_what_it_was(self):
        for body in ({"name": "Анна"}, {"name": "Анна", "devices": [{"name": "Телефон", "proto": "wg"}]}):
            r = api.add_user(Req(body))
            st = self.st()
            self.assertEqual(list(r), ["public_key"])
            self.assertFalse({"groups", "devices"} & st.keys())
            self.assertEqual(self.dev(r["public_key"])["name"], "Анна")
            self.assertEqual([s["pk"] for s in st["shares"].values() if s["pk"] == r["public_key"]], [r["public_key"]])

    def test_several(self):
        cid, pks = self.ivan()
        st = self.st()
        self.assertTrue(groups.is_cid(cid))
        self.assertEqual((groups.members(st, cid), st["groups"][cid]["name"]), (pks, "Иван"))
        self.assertEqual([(self.dev(pk)["proto"], self.dev(pk)["name"], self.dev(pk)["device"]) for pk in pks],
                         [("awg", "Иван · Телефон", "Телефон"), ("wg", "Иван · Роутер", "Роутер"), ("socks", "Иван · Браузер", "Браузер")])
        self.assertEqual([s["pk"] for s in st["shares"].values() if s["pk"] in (cid, *pks)], [cid])      # ссылка одна
        self.assertEqual([pk in st["keys"] for pk in pks], [True, True, False])
        self.assertEqual(self.on(*pks), [True] * 3)                     # своих правил ещё нет — ждать нечего
        added = [m for m in self.events if m.key == "ev.user_added"]
        self.assertEqual([m.p["name"] for m in added], ["Иван"])

    def test_answer_has_what_a_socks_user_needs(self):
        r = self.add("Иван", ("Телефон", "awg"), ("Браузер", "socks"))
        self.assertTrue(r["devices"][1]["link"].startswith("tg://socks?"))
        self.assertEqual(set(r["devices"][0]), {"public_key"})

    def test_all_or_none(self):
        panel.store.mutate(lambda st: st.setdefault("await_first", {}))
        before = self.st()
        peers = [len(self.e.srv.load(t)[0].peers) for t in self.e.srv._servers()]
        with mock.patch.object(self.wg, "sync", side_effect=OSError("no")):
            with self.assertRaises(OSError):
                self.add("Иван", ("Телефон", "awg"), ("Роутер", "wg"), ("Браузер", "socks"))
        self.assertEqual(self.st(), before)
        self.assertEqual([len(self.e.srv.load(t)[0].peers) for t in self.e.srv._servers()], peers)
        self.assertEqual([m.key for m in self.events], [])

    def test_all_or_none_for_one_more_device(self):
        pk = self.add("Иван")["public_key"]
        api.put_client(Req({"outbound": "up:uz1"}), pk)
        before = self.st()
        with mock.patch.object(self.wg, "sync", side_effect=OSError("no")):
            with self.assertRaises(OSError):
                api.add_device(Req({"name": "Роутер", "proto": "wg"}), pk)
        self.assertEqual(self.st(), before)

    def test_the_field_and_the_row_of_an_error(self):
        ok = {"name": "a", "proto": "awg"}
        bad = lambda d: self.key(api.add_user, Req({"name": "Иван", "devices": [ok, d]}))  # noqa: E731
        self.assertEqual(bad({"name": "b", "proto": "x"}), ("err.bad_value", "device_proto_1"))
        self.assertEqual(bad({"name": "b", "proto": "socks", "login": "я"})[1], "device_login_1")
        self.assertEqual(bad({"proto": "awg", "name": 5}), ("err.name_required", "device_name_1"))
        self.assertEqual(bad([])[0], "err.bad_value")
        s = {"name": "b", "proto": "socks", "login": "same"}
        self.assertEqual(self.key(api.add_user, Req({"name": "Иван", "devices": [s, s]})), ("err.socks_login_taken", "device_login_1"))
        for ds in ([], {}, [ok] * (groups.DEVICES_MAX + 1)):
            self.assertEqual(self.key(api.add_user, Req({"name": "Иван", "devices": ds})), ("err.bad_value", "devices"))
        self.assertEqual(self.key(api.add_user, Req({"name": " ", "devices": [ok, ok]}))[0], "err.name_required")

    def test_one_more(self):
        """Клиент с одним устройством получает номер: выход, правила, лимит и ссылка — его, первое — с его именем."""
        pk = self.add("Иван")["public_key"]
        api.put_client(Req({"outbound": "up:uz1", "note": "x"}), pk)
        api.put_limits(Req({"quota_gb": 5}), pk)
        tok = next(t for t, s in self.st()["shares"].items() if s["pk"] == pk)
        r = api.add_device(Req({"name": "Роутер", "proto": "wg"}), pk)
        st, cid = self.st(), r["client"]
        self.assertEqual((groups.members(st, cid), st["clients"][cid]["outbound"], st["limits"][cid]["quota"]),
                         ([pk, r["public_key"]], "up:uz1", 5 * limits.GB))
        self.assertFalse({pk, r["public_key"]} & (set(st["clients"]) | set(st["limits"])))
        self.assertEqual((st["shares"][tok]["pk"], len([1 for s in st["shares"].values() if s["pk"] in (cid, pk, r["public_key"])])), (cid, 1))
        self.assertEqual([self.dev(x)["name"] for x in (pk, r["public_key"])], ["Иван", "Иван · Роутер"])
        r2 = api.add_device(Req({"name": "ТВ", "proto": "awg"}), cid)
        self.assertEqual(r2["client"], cid)
        self.assertEqual(len(groups.members(self.st(), cid)), 3)

    def test_too_many(self):
        cid, _ = self.ivan()
        with mock.patch.object(groups, "DEVICES_MAX", 3):
            self.assertEqual(self.key(api.add_device, Req({"name": "x", "proto": "awg"}), cid)[0], "err.bad_value")

    def test_nobody_to_add_to(self):
        for who in (tb.key(), "c_nobody"):
            self.assertEqual(self.key(api.add_device, Req({"name": "x", "proto": "awg"}), who)[0], "err.not_found")
        self.assertEqual(self.key(api.add_device, Req({"name": "x"}), "../x")[0], "err.bad_client_key")


class WaitTest(Server):
    """Новое устройство клиента со своим выходом не живёт ни мига до правил со своим адресом."""

    def test_off_until_the_rules_stand(self):
        cid, _ = self.ivan("block")
        seen = {}
        real = self.e.srv._write

        def write(t, sc, rows=None, **kw):
            for p in sc.peers:
                seen.setdefault(p.public_key, p.enabled)
            return real(t, sc, rows, **kw)
        with mock.patch.object(self.e.srv, "_write", write):
            pk = api.add_device(Req({"name": "ТВ", "proto": "wg"}), cid)["public_key"]
        self.assertFalse(seen[pk])
        self.assertTrue(self.st()["devices"][pk]["wait"])
        order = []
        put, sync = self.e._put_rules, self.e.srv.sync_devices
        with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")), \
                mock.patch.object(self.e, "_put_rules", lambda t, st, path, text: (order.append(self.dev(pk)["ip"] in text), put(t, st, path, text))), \
                mock.patch.object(self.e.srv, "sync_devices", lambda: (order.append("sync"), sync())):
            self.e.applied_hash = None
            self.e.reconcile()
        self.assertEqual(order, [True, "sync"])                         # сперва правила с его адресом, потом — включить
        self.assertTrue(self.dev(pk)["enabled"])
        self.assertNotIn("wait", self.st()["devices"][pk])

    def test_rules_did_not_stand(self):
        cid, _ = self.ivan("block")
        pk = api.add_device(Req({"name": "ТВ", "proto": "wg"}), cid)["public_key"]
        with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")), mock.patch.object(self.e, "_put_rules", side_effect=OSError("nft")):
            self.e.applied_hash = None
            with self.assertRaises(OSError):
                self.e.reconcile()
        self.assertFalse(self.dev(pk)["enabled"])

    def test_custom_rules_wait_too(self):
        cid, _ = self.ivan()
        lid = next(x["id"] for x in self.st()["lists"] if x["kind"] != "domains") if self.st()["lists"] else None
        if lid is None:
            panel.store.mutate(lambda st: st["lists"].append({"id": "n1", "kind": "custom", "name": "n1", "source": "1.2.3.0/24"}))
            lid = "n1"
        api.put_client(Req({"outbound": "inherit", "rules_mode": "custom", "rules": [{"lists": [lid], "outbound": "block"}]}), cid)
        self.assertFalse(self.dev(api.add_device(Req({"name": "ТВ", "proto": "awg"}), cid)["public_key"])["enabled"])

    def test_disabled_meanwhile(self):
        cid, _ = self.ivan("block")
        pk = api.add_device(Req({"name": "ТВ", "proto": "wg"}), cid)["public_key"]
        api.set_client_enabled(cid, False)
        self.e.srv.sync_devices()
        self.assertEqual((self.dev(pk)["enabled"], "wait" in self.st()["devices"][pk]), (False, False))
        api.set_client_enabled(cid, True)
        self.assertTrue(self.dev(pk)["enabled"])

    def test_device_of_a_disabled_client(self):
        cid, pks = self.ivan()
        api.set_client_enabled(cid, False)
        pk = api.add_device(Req({"name": "ТВ", "proto": "wg"}), cid)["public_key"]
        self.e.srv.sync_devices()
        self.assertEqual(self.on(pk, *pks), [False] * 4)
        one = self.add("Анна")["public_key"]                            # и у клиента с одним устройством
        api.set_client_enabled(one, False)
        r = api.add_device(Req({"name": "ТВ", "proto": "wg"}), one)
        self.e.srv.sync_devices()
        self.assertEqual((self.on(one, r["public_key"]), self.st()["groups"][r["client"]]["off"]), ([False, False], True))


class WhoseTest(Server):
    def test_from_any_device_it_is_the_client_that_changes(self):
        cid, (a, w, s) = self.ivan()
        api.put_client(Req({"outbound": "block", "note": "n"}), w)
        api.set_client_out(s, "up:uz1")
        st = self.st()
        self.assertEqual((st["clients"][cid]["outbound"], st["clients"][cid]["note"], st["clients"][cid]["name"]), ("up:uz1", "n", "Иван"))
        self.assertFalse({a, w, s} & set(st["clients"]))

    def test_deleted_while_the_window_was_open(self):
        cid, _ = self.ivan()
        api.delete_user(cid)
        self.assertEqual(self.key(api.put_client, Req({"outbound": "block"}), cid)[0], "err.client_gone")
        self.assertNotIn(cid, self.st()["clients"])


class SwitchTest(Server):
    def test_a_device_switched_off_alone_stays_off(self):
        cid, (a, w, s) = self.ivan()
        api.edit_user(Req({"enabled": False}), w)
        self.assertEqual((self.on(a, w, s), self.st()["devices"][w].get("off")), ([True, False, True], True))
        api.edit_user(Req({"enabled": False}), cid)
        self.assertEqual(self.on(a, w, s), [False] * 3)
        api.edit_user(Req({"enabled": True}), cid)
        self.assertEqual(self.on(a, w, s), [True, False, True])
        api.edit_user(Req({"enabled": True}), w)
        self.assertEqual((self.on(a, w, s), "off" in self.st()["devices"][w]), ([True] * 3, False))

    def test_all_were_off_alone(self):
        cid, pks = self.ivan()
        for pk in pks:
            api.set_client_enabled(pk, False)
        self.assertFalse(groups.client_on(self.st(), cid))
        api.set_client_enabled(cid, True)
        self.assertEqual(self.on(*pks), [True] * 3)
        self.assertFalse([1 for d in self.st()["devices"].values() if d.get("off")])

    def test_one_event_for_the_client(self):
        cid, _ = self.ivan()
        self.events.clear()
        api.set_client_enabled(cid, False)
        self.assertEqual([(m.key, m.p["name"]) for m in self.events], [("ev.user_disabled", "Иван")])

    def test_one_device_of_a_disabled_client(self):
        cid, (a, w, s) = self.ivan()
        api.set_client_enabled(cid, False)
        api.set_client_enabled(w, True)
        st = self.st()
        self.assertEqual((self.on(a, w, s), st["groups"][cid].get("off")), ([False, True, False], None))
        self.assertEqual([st["devices"][k].get("off") for k in (a, w, s)], [True, None, True])
        self.e.srv.sync_devices()
        self.assertEqual(self.on(a, w, s), [False, True, False])

    def test_names_did_not_read(self):
        """Имён из файла нет — имя устройства из записи панели, а не пустое: новое имя клиента не стёрло бы его."""
        cid, pks = self.ivan()
        self.e.clients = self.e.srv.list_clients(self.e.target, names=False)
        api.edit_user(Req({"name": "Пётр"}), cid)
        self.assertEqual([self.dev(pk)["name"] for pk in pks], ["Пётр · Телефон", "Пётр · Роутер", "Пётр · Браузер"])

    def test_nobody(self):
        self.assertEqual(self.key(api.set_client_enabled, "c_nobody", True)[0], "err.not_found")

    def test_changed_by_someone_else(self):
        """Прежний выпуск, приложение, правка файла: отключённое там — отдельно; включённое у отключённого клиента — он включён с ним."""
        cid, (a, w, s) = self.ivan()
        self.e.srv.update_client(a, enabled=False)
        self.e.srv.sync_devices()
        self.assertTrue(self.st()["devices"][a]["off"])
        self.e.srv.update_client(a, enabled=True)
        self.e.srv.sync_devices()
        self.assertNotIn("off", self.st()["devices"][a])
        api.set_client_enabled(cid, False)
        self.e.srv.update_client(a, enabled=True)
        self.e.srv.sync_devices()
        self.assertEqual((groups.client_on(self.st(), cid), self.on(a, w, s)), (True, [True, False, False]))

    def test_a_server_that_does_not_read(self):
        """Файл одного сервера не прочитался — устройства остальных включаются."""
        cid, _ = self.ivan("block")
        pk = api.add_device(Req({"name": "ТВ", "proto": "wg"}), cid)["public_key"]
        load = self.e.srv.load
        with mock.patch.object(self.e.srv, "load", lambda t, names=True: load(t, names) if t.proto != "awg" else (_ for _ in ()).throw(
                users.UserError(users.Msg("srv.no_server")))), mock.patch.object(self.e.srv, "list_clients", return_value=self.e.clients):
            self.e.srv.sync_devices()
        self.assertTrue(self.dev(pk)["enabled"])

    def test_its_server_was_off_when_the_client_was_switched_off(self):
        cid, (a, w, s) = self.ivan()
        t = self.e.target
        t.wg = None
        self.e.clients = self.e.srv.list_clients(t)
        api.set_client_enabled(cid, False)
        t.wg = self.wg
        self.e.clients = self.e.srv.list_clients(t)
        self.assertTrue(self.dev(w)["enabled"])
        self.e.srv.sync_devices()
        self.assertEqual((self.on(a, w, s), groups.client_on(self.st(), cid)), ([False] * 3, False))


class LimitTest(Server):
    """Срок и лимит — на клиента: сумма устройств, отключаются и возвращаются вместе, уведомление одно."""

    def test_the_sum_of_the_devices(self):
        cid, pks = self.ivan()
        api.put_limits(Req({"quota_gb": 1}), pks[1])                    # с окна любого устройства — лимит клиента
        self.assertEqual(self.st()["limits"][cid]["quota"], limits.GB)
        for pk in pks[:2]:
            self.spend(pk, limits.GB // 2 - 1)
        limits.enforce(self.e)
        self.assertEqual(self.on(*pks), [True] * 3)
        api.set_client_enabled(pks[0], False)
        self.events.clear()
        self.spend(pks[0], 2)
        limits.enforce(self.e)
        self.assertEqual((self.on(*pks), self.st()["limits"][cid]["auto_off"]), ([False] * 3, "quota:" + MK))
        self.assertEqual([(m.p["name"], m.p.get("pk")) for m in self.events if m.key == "ev.client_quota"], [("Иван", cid)])
        self.events.clear()
        limits.enforce(self.e)
        self.assertEqual(self.events, [])
        api.put_limits(Req({"quota_gb": 5}), cid)                       # подняли — вернулись все, кроме отключённого отдельно
        self.assertEqual((self.on(*pks), self.st()["limits"][cid]["auto_off"]), ([False, True, True], None))

    def test_new_month(self):
        cid, pks = self.ivan()
        api.put_limits(Req({"quota_gb": 1}), cid)
        self.spend(pks[0], limits.GB)
        limits.enforce(self.e)
        self.assertEqual(self.on(*pks), [False] * 3)
        with mock.patch.object(self.e.traffic, "month", lambda pk, mk=None: [0, 0]):
            limits.enforce(self.e, now=time.time() + 32 * 86400)
        self.assertEqual(self.on(*pks), [True] * 3)

    def test_expired(self):
        cid, pks = self.ivan()
        api.put_limits(Req({"expires": time.time() - 5}), cid)
        limits.enforce(self.e)
        self.assertEqual((self.on(*pks), self.st()["limits"][cid]["auto_off"]), ([False] * 3, "exp"))
        self.assertTrue(api.apply_limits(pks[0], None, None, "month"))
        self.assertEqual(self.on(*pks), [True] * 3)

    def test_switched_on_by_hand(self):
        cid, pks = self.ivan()
        api.put_limits(Req({"quota_gb": 1}), cid)
        self.spend(pks[0], limits.GB)
        limits.enforce(self.e)
        api.set_client_enabled(pks[1], False)                           # отдельное устройство — не о лимите клиента
        self.assertEqual(self.st()["limits"][cid]["auto_off"], "quota:" + MK)
        api.set_client_enabled(cid, True)
        limits.enforce(self.e)
        self.assertEqual((self.on(*pks), self.st()["limits"][cid]["auto_off"]), ([True, False, True], None))


class JoinTest(Server):
    """«Из клиентов» и «Отделить»."""

    def anna(self, out="direct"):
        pk = self.add("Планшет")["public_key"]
        api.put_client(Req({"outbound": out}), pk)
        api.put_limits(Req({"quota_gb": 3}), pk)
        self.spend(pk, 7)
        return pk

    def test_from_clients(self):
        cid, _ = self.ivan("block")
        pk = self.anna()
        tok = next(t for t, s in self.st()["shares"].items() if s["pk"] == pk)
        conf = self.e.srv.client_config(pk)["conf"]
        self.e._drops = {}
        r = api.add_device(Req({"from": pk}), cid)
        st = self.st()
        self.assertEqual((r["client"], groups.rec(st, pk)["outbound"], pk in st["clients"], pk in st["limits"]), (cid, "block", False, False))
        self.assertNotIn(tok, st["shares"])                             # по прежней ссылке открылись бы конфиги всех устройств
        self.assertIsNone(api.share_info(tok))
        self.assertEqual(self.e.srv.client_config(pk)["conf"], conf)
        self.assertEqual(self.dev(pk)["name"], "Иван · Планшет")
        self.assertEqual(groups.used(st, self.e.traffic, cid, "total"), 0)       # в лимит — трафик с переноса
        self.assertIn(self.dev(pk)["ip"], self.e._drops)                # прежний путь — оборвать
        self.assertTrue(r["reconnect"])

    def test_to_a_disabled_client(self):
        cid, _ = self.ivan()
        api.set_client_enabled(cid, False)
        pk = self.anna()
        api.add_device(Req({"from": pk}), cid)
        self.e.srv.sync_devices()
        self.assertEqual((self.on(pk), self.st()["devices"][pk].get("off")), ([False], None))
        api.set_client_enabled(cid, True)
        self.assertEqual(self.on(pk), [True])
        one, pk = self.add("Пётр")["public_key"], self.anna()           # и к клиенту с одним устройством
        api.set_client_enabled(one, False)
        cid = api.add_device(Req({"from": pk}), one)["client"]
        self.assertTrue(self.st()["groups"][cid]["off"])
        self.e.srv.sync_devices()
        self.assertEqual(self.on(one, pk), [False, False])

    def test_switched_off_by_hand_stays_off(self):
        cid, _ = self.ivan()
        pk = self.anna()
        api.set_client_enabled(pk, False)
        api.add_device(Req({"from": pk}), cid)
        self.assertTrue(self.st()["devices"][pk]["off"])
        self.e.srv.sync_devices()
        self.assertEqual((self.on(pk), self.st()["devices"][pk]["off"]), ([False], True))

    def test_out_of_its_own_limit(self):
        cid, _ = self.ivan()
        pk = self.anna()
        self.spend(pk, 3 * limits.GB)
        limits.enforce(self.e)
        self.assertEqual(self.on(pk), [False])
        api.add_device(Req({"from": pk}), cid)
        self.assertEqual(self.on(pk), [False])                          # до правил нового хозяина — нет
        self.assertNotIn("off", self.st()["devices"][pk])
        self.e.srv.sync_devices()
        self.assertEqual(self.on(pk), [True])

    def test_lists_of_its_own_rules_go(self):
        cid, _ = self.ivan()
        pk = self.anna()
        panel.store.mutate(lambda st: st["lists"].append({"id": "lmine", "kind": "custom", "name": "m", "source": "1.2.3.0/24"}))
        api.put_client(Req({"outbound": "inherit", "rules_mode": "custom", "rules": [{"lists": ["lmine"], "outbound": "block"}]}), pk)
        api.add_device(Req({"from": pk}), cid)
        self.assertIsNone(store.Store.lst(self.st(), "lmine"))

    def test_not_possible(self):
        cid, pks = self.ivan()
        cid2, pks2 = self.ivan()
        pk = self.anna()
        for who, body in ((cid, pks[0]), (cid, pks2[0]), (pk, pk)):
            self.assertEqual(self.key(api.add_device, Req({"from": body}), who)[0], "err.bad_value", (who, body))
        self.assertEqual(self.key(api.add_device, Req({"from": tb.key()}), cid)[0], "err.not_found")
        self.assertEqual(self.key(api.add_device, Req({"from": cid2}), cid)[0], "err.bad_client_key")

    def test_disk_full_nothing_changes(self):
        cid, _ = self.ivan()
        api.set_client_enabled(cid, False)
        pk = self.anna()
        before = self.st()
        with mock.patch.object(panel.store, "_write", side_effect=OSError("full")):
            with self.assertRaises(OSError):
                api.add_device(Req({"from": pk}), cid)
        self.assertEqual((self.on(pk), self.st()), ([True], before))

    def test_the_name_did_not_write(self):
        """Файл имён не записался после переноса: устройство уже у клиента, ответ — «готово», а не ошибка."""
        cid, _ = self.ivan("block")
        pk = self.anna()
        with mock.patch.object(self.e.srv, "_rename_files", side_effect=OSError("full")):
            self.assertEqual(api.add_device(Req({"from": pk}), cid)["client"], cid)
        self.assertEqual((groups.rec(self.st(), pk)["outbound"], self.dev(pk)["device"]), ("block", "Планшет"))

    def test_detach(self):
        cid, (a, w, s) = self.ivan("block")
        api.put_limits(Req({"quota_gb": 3, "rate_down": 7}), cid)
        self.spend(w, 50)
        conf = self.e.srv.client_config(w)["conf"]
        api.detach_device(Req({}), w)
        st = self.st()
        self.assertEqual((st["clients"][w]["outbound"], st["limits"][w]["quota"], st["limits"][w]["rate_down"]), ("block", 3 * limits.GB, 7.0))
        self.assertEqual((groups.members(st, cid), st["clients"][cid]["outbound"]), ([a, s], "block"))
        self.assertEqual((self.dev(w)["name"], self.on(w), "client" in self.dev(w)), ("Иван · Роутер", [True], False))
        self.assertEqual(self.e.srv.client_config(w)["conf"], conf)
        self.assertEqual((groups.used(st, self.e.traffic, cid, "total"), self.e.traffic.total(w)), (50, [0, 0]))      # посчитанное — у клиента
        self.assertFalse([1 for x in st["shares"].values() if x["pk"] == w])

    def test_detach_down_to_one(self):
        """Осталось одно — клиент снова обычный: правила, лимит, ссылка, имя и счёт — его."""
        pk = self.add("Иван")["public_key"]
        api.put_client(Req({"outbound": "up:uz1"}), pk)
        api.put_limits(Req({"quota_gb": 3}), pk)
        tok = next(t for t, x in self.st()["shares"].items() if x["pk"] == pk)
        w = api.add_device(Req({"name": "Роутер", "proto": "wg"}), pk)["public_key"]
        self.spend(w, 9), self.spend(pk, 5)
        api.detach_device(Req({}), pk)                                  # отделяется первое: ссылка и счёт — у клиента, то есть у роутера
        self.e.clients = self.e.srv.list_clients(self.e.target)         # роутер ещё ждал правил: включить его и вернуть клиенту ключ — проход
        self.e.srv.sync_devices()
        self.assertEqual(self.on(w), [True])
        st = self.st()
        self.assertFalse({"groups", "devices"} & st.keys())
        self.assertEqual((st["clients"][w]["outbound"], st["limits"][w]["quota"], st["shares"][tok]["pk"]), ("up:uz1", 3 * limits.GB, w))
        self.assertEqual(st["clients"][pk]["outbound"], "up:uz1")
        self.assertEqual((self.dev(w)["name"], self.dev(pk)["name"]), ("Иван", "Иван · AmneziaWG"))       # двух «Иванов» не различить
        self.assertEqual((self.e.traffic.total(w), self.e.traffic.total(pk)), ([14, 0], [0, 0]))

    def test_detach_out_of_the_limit(self):
        cid, (a, w, s) = self.ivan()
        api.put_limits(Req({"quota_gb": 1}), cid)
        api.set_client_enabled(s, False)
        self.spend(a, limits.GB)
        limits.enforce(self.e)
        for pk in (w, s):
            api.detach_device(Req({}), pk)
        limits.enforce(self.e)
        self.assertEqual(self.on(a, w, s), [False, True, False])        # у отделённого лимит свой; отключённое отдельно — отключено

    def test_not_a_device(self):
        self.assertEqual(self.key(api.detach_device, Req({}), self.anna())[0], "err.not_found")


class DeleteTest(Server):
    def test_a_device(self):
        cid, (a, w, s) = self.ivan("block")
        self.spend(a, 9)
        api.delete_user(a)
        st = self.st()
        self.assertEqual((groups.members(st, cid), st["clients"][cid]["outbound"], a in st["keys"]), ([w, s], "block", False))
        self.assertEqual(groups.used(st, self.e.traffic, cid, "total"), 9)
        self.assertNotIn(a, self.e.traffic.data)
        self.assertTrue([1 for x in st["shares"].values() if x["pk"] == cid])          # ссылка — клиента, а не первого ключа

    def test_the_whole_client(self):
        cid, pks = self.ivan("block")
        self.spend(pks[0], 9)
        self.events.clear()
        api.del_user(Req({}), cid)
        st = self.st()
        self.assertEqual([self.dev(pk) for pk in pks], [None] * 3)
        self.assertFalse({"groups", "devices"} & st.keys())
        self.assertNotIn(cid, json.dumps(st))
        self.assertFalse([k for k in self.e.traffic.data if k in (cid, *pks)])
        self.assertEqual([(m.key, m.p["name"]) for m in self.events], [("ev.user_deleted", "Иван")])

    def test_a_device_on_a_switched_off_server(self):
        """Файлов выключенного сервера сейчас не достать: удалённый клиент остался бы в них без правил и вернулся бы с сервером."""
        cid, (a, w, s) = self.ivan("block")
        self.e.target.wg = None
        self.e.clients = self.e.srv.list_clients(self.e.target)
        self.assertEqual(self.key(api.delete_user, cid)[0], "srv.no_wg")
        self.assertEqual(groups.members(self.st(), cid), [a, w, s])
        self.assertIsNotNone(self.dev(a))

    def test_the_only_device_left(self):
        """Остальные удалили в прежнем выпуске, и проход ещё не собрал клиента: удалить его — это удалить клиента, со счётом и списками."""
        cid, (a, w, s) = self.ivan()
        panel.store.mutate(lambda st: st["lists"].append({"id": "lmine", "kind": "custom", "name": "m", "source": "1.2.3.0/24"}))
        api.put_client(Req({"outbound": "inherit", "rules_mode": "custom", "rules": [{"lists": ["lmine"], "outbound": "block"}]}), cid)
        panel.store.mutate(lambda st: [st["devices"].pop(k) for k in (w, s)])
        self.spend(cid, 4)
        api.delete_user(a)
        self.assertNotIn(cid, json.dumps(self.st()))
        self.assertNotIn(cid, self.e.traffic.data)
        self.assertIsNone(store.Store.lst(self.st(), "lmine"))

    def test_its_lists_go_only_with_the_client(self):
        cid, pks = self.ivan()
        panel.store.mutate(lambda st: st["lists"].append({"id": "lmine", "kind": "custom", "name": "m", "source": "1.2.3.0/24"}))
        api.put_client(Req({"outbound": "inherit", "rules_mode": "custom", "rules": [{"lists": ["lmine"], "outbound": "block"}]}), cid)
        api.delete_user(pks[0])
        self.assertIsNotNone(store.Store.lst(self.st(), "lmine"))
        api.delete_user(cid)
        self.assertIsNone(store.Store.lst(self.st(), "lmine"))


class NamesTest(Server):
    def test_client(self):
        pk = self.add("Иван")["public_key"]
        r = api.add_device(Req({"name": "Роутер", "proto": "wg"}), pk)
        api.put_client(Req({"outbound": "block"}), r["client"])
        api.edit_user(Req({"name": "Пётр"}), r["client"])
        self.assertEqual([self.dev(x)["name"] for x in (pk, r["public_key"])], ["Пётр", "Пётр · Роутер"])
        st = self.st()
        self.assertEqual((st["groups"][r["client"]]["name"], st["clients"][r["client"]]["name"]), ("Пётр", "Пётр"))
        self.assertEqual([m.p["client"] for m in store.Store.outbound_refs(st, "block") if m.key == "ref.client"][-1:], ["Пётр"])

    def test_device(self):
        cid, (a, w, s) = self.ivan()
        api.edit_user(Req({"name": "Дача"}), w)
        self.assertEqual((self.dev(w)["name"], self.dev(w)["device"], self.dev(a)["name"]), ("Иван · Дача", "Дача", "Иван · Телефон"))
        self.assertEqual(self.key(api.edit_user, Req({"name": "  "}), w)[0], "err.name_required")

    def test_renamed_elsewhere(self):
        cid, (a, w, s) = self.ivan()
        self.e.srv.update_client(w, name="router")
        self.assertEqual((self.dev(w)["device"], self.dev(w)["client_name"]), ("router", "Иван"))

    def test_one_device_left_after_the_previous_release(self):
        cid, (a, w, s) = self.ivan("block")
        panel.store.mutate(lambda st: [st["devices"].pop(k) for k in (w, s)])
        self.spend(cid, 4)
        self.e.srv.sync_devices()
        st = self.st()
        self.assertFalse({"groups", "devices"} & st.keys())
        self.assertEqual((st["clients"][a]["outbound"], self.dev(a)["name"], self.e.traffic.total(a)), ("block", "Иван", [4, 0]))


class ViewTest(Server):
    def test_state(self):
        cid, (a, w, s) = self.ivan("up:uz1")
        api.put_limits(Req({"quota_gb": 5}), cid)
        self.spend(a, 3), self.spend(w, 4)
        v = api_state._state_view()
        rows = {c["public_key"]: c for c in v["clients"]}
        for pk in (a, w, s):
            self.assertEqual((rows[pk]["policy"]["outbound"], rows[pk]["limits"]["quota"], rows[pk]["client"]), ("up:uz1", 5 * limits.GB, cid))
            self.assertTrue(rows[pk]["share_url"])
        self.assertEqual((v["groups"][cid]["name"], v["groups"][cid]["traffic"]["total_rx"], v["groups"][cid]["devices"]), ("Иван", 7, [a, w, s]))

    def test_state_without_such_clients(self):
        self.add("Анна")
        v = api_state._state_view()
        self.assertNotIn("groups", v)
        self.assertFalse([1 for c in v["clients"] if {"client", "device"} & c.keys()])

    def test_the_personal_page(self):
        cid, (a, w, s) = self.ivan()
        api.put_limits(Req({"quota_gb": 5}), cid)
        self.spend(a, 3), self.spend(w, 4)
        tok = next(t for t, x in self.st()["shares"].items() if x["pk"] == cid)
        d = api.share_info(tok)
        self.assertEqual((d["enabled"], d["traffic"]["total_rx"], d["limits"]["quota"], d["has_config"]), (True, 7, 5 * limits.GB, True))
        self.assertNotIn("by_out", d["traffic"])
        self.assertEqual(d["config"]["conf"], self.e.srv.client_config(a)["conf"])
        api.set_client_enabled(a, False)                                # отключённое отдельно — без конфига
        self.assertEqual(api.share_info(tok)["config"]["conf"], self.e.srv.client_config(w)["conf"])

    def test_one_link(self):
        cid, pks = self.ivan()
        self.assertEqual({api.ensure_share(x) for x in (cid, *pks)}, {api.ensure_share(cid)})
        old = api.ensure_share(cid)
        new = api.renew_share(Req({}), pks[1])["url"]
        self.assertNotEqual(old, new)
        self.assertEqual(api.ensure_share(pks[0]), new)
        api.delete_share(Req({}), pks[2])
        self.assertFalse([1 for x in self.st()["shares"].values() if x["pk"] in (cid, *pks)])

    def test_the_bot(self):
        cid, (a, w, s) = self.ivan("up:uz1")
        api.put_limits(Req({"quota_gb": 5}), cid)
        self.spend(a, 3), self.spend(w, 4)
        ops = api_tg.bot_ops
        st = ops.snapshot()
        self.assertEqual({(st["clients"][k]["outbound"], st["limits"][k]["quota"]) for k in (a, w, s)}, {("up:uz1", 5 * limits.GB)})
        self.assertEqual((ops.used(w, "month"), ops.client_name(cid)), (7, "Иван"))
        ops.set_client_out(w, "block")
        self.assertEqual(self.st()["clients"][cid]["outbound"], "block")
        self.assertNotIn(w, self.st()["clients"])

    def test_the_bots_link_lives_through_a_second_device(self):
        """Чат привязан к клиенту с одним устройством; ему добавили второе, потом убрали — приглашение то же."""
        from app import tgbot
        pk = self.add("Иван")["public_key"]
        tok = next(t for t, x in self.st()["shares"].items() if x["pk"] == pk)
        b = tgbot.Bot.__new__(tgbot.Bot)
        b.ops, b._st, b._client_t, b._denied, b._cfg_t = api_tg.bot_ops, {"links": {"7": {"pk": pk, "tok": tok, "lang": "ru", "t": 1}}}, {}, {}, {}
        b._save, b.client_card, b._client_send = mock.Mock(), mock.Mock(), mock.Mock()

        def linked(who):
            b._client_t.clear()
            b.client_card.reset_mock()
            b.on_client({"lang": "ru"}, {"id": 7}, {}, "hi")
            self.assertTrue(b.client_card.called)
            self.assertEqual(b._st["links"]["7"]["pk"], who)
        r = api.add_device(Req({"name": "Роутер", "proto": "wg"}), pk)
        linked(r["client"])
        api.delete_user(pk)
        linked(r["public_key"])
        api.renew_share(Req({}), r["public_key"])                       # приглашение обновили — отвязан
        b._client_t.clear()
        b.client_card.reset_mock()
        b.on_client({"lang": "ru"}, {"id": 7}, {}, "hi")
        self.assertFalse(b.client_card.called)
        self.assertEqual(b._st["links"], {})

    def test_a_reminder_finds_the_chat(self):
        """Событие о клиенте из устройств — с его номером, а чат привязали, когда устройство было одно."""
        from app import tgbot
        pk = self.add("Иван")["public_key"]
        tok = next(t for t, x in self.st()["shares"].items() if x["pk"] == pk)
        cid = api.add_device(Req({"name": "Роутер", "proto": "wg"}), pk)["client"]
        b = tgbot.Bot(panel.store, api_tg.bot_ops, self.e.stop_ev)
        b._st = {"links": {"7": {"pk": pk, "tok": tok, "lang": "ru", "t": 1}}}
        with mock.patch.object(tgbot, "clients_on", return_value=True), mock.patch.object(tgbot.threading, "Thread"), \
                mock.patch.object(b, "_remind_text", return_value="soon"), mock.patch.object(tgbot.notify, "send") as send:
            b.remind("ev.client_expired", cid)
            b._reminders.append([*b._remind_q.get_nowait(), set()])
            self.assertTrue(b.remind_flush())
        self.assertEqual([c.args[1] for c in send.call_args_list], ["7"])

    def test_rule_traffic(self):
        cid, (a, w, s) = self.ivan()
        for pk in (a, w):
            self.e.traffic.data[pk] = {"total": [0, 0], "months": {}, "last": None, "by_rule": {MK: {"_d": [5, 1]}}}
        self.assertEqual(api.rule_traffic(Req({}), a)["rules"], {"_d": [10, 2]})
        self.assertEqual(api.rule_traffic(Req({}), cid)["rules"], {"_d": [10, 2]})
        panel.store.mutate(lambda st: st["clients"].__setitem__(cid, {"outbound": "inherit", "rules_mode": "custom", "rules": []}))
        self.e.traffic.data[a]["by_rule"][MK]["rx"] = [5, 1]
        self.assertFalse([x for x in api_routing.rule_top(Req({}), "rx")["top"] if x["pk"] == a])         # свои правила — не общие


class WriteTest(Server):
    def test_on_the_disk_of_the_panel(self):
        """state.json панели: номера клиента нет нигде, кроме его записи, и новая панель читает его так же."""
        cid, pks = self.ivan("block")
        with open(panel.store.path) as f:
            d = json.load(f)
        self.assertNotIn(cid, json.dumps({k: v for k, v in d.items() if k != "groups"}))
        self.assertEqual([d["clients"][pk]["outbound"] for pk in pks], ["block"] * 3)
        got = store.Store(panel.store.path).snapshot()
        self.assertEqual({k: got[k] for k in ("groups", "devices", "clients", "limits")}, {k: self.st()[k] for k in ("groups", "devices", "clients", "limits")})

    def test_ids(self):
        self.assertEqual([checks.client_id(v) for v in ("c_ab12", K[0])], ["c_ab12", K[0]])
        for v in ("c_", "c_AB", "c_a b", "c_ab\n", "x", None, 5, "c_" + "a" * 23):
            with self.assertRaises(HTTPError):
                checks.client_id(v)
        self.assertEqual(protos.PROTOS, ("awg", "wg", "socks"))
        self.assertTrue(users.NAME_MAX <= groups.NAME_MAX)


if __name__ == "__main__":
    unittest.main()

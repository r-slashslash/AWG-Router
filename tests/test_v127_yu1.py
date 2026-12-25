"""1.27.0, «Решения Ю», часть 1: клиенты и устройства. Удалённого и отключённого сервер не пускает, даже если панель умерла посреди
правки (Ю1.11); устройство, ждущее правил, не включает никто, кроме прохода (Ю1.01, Ю1.03); лишнее устройство не видно, но помнится,
чьё оно (Ю1.04); имя и «Отделить» — по записи, а не по списку прошлого прохода (Ю1.05); «Протокол» не оставляет клиента без обоих
ключей (Ю1.07); отказ одного сервера не держит остальных (Ю1.08). Каждая защита проверена ломкой (скрипт вне репозитория)."""
import copy
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_v127_s32c as c  # noqa: E402
from app import groups, limits, lists, panel, store, system, users  # noqa: E402
from app.api import clients as api  # noqa: E402
from app.api import state as api_state  # noqa: E402
from app.i18n import MsgError  # noqa: E402
from app.web import HTTPError  # noqa: E402

Req = c.Req
APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app")


class Base(c.Server):
    def refresh(self):
        self.e.clients = self.e.srv.list_clients(self.e.target)

    def passes(self, n=2):
        """Проход — та его часть, что про клиентов: список, лимиты, устройства, живые."""
        for _ in range(n):
            self.refresh()
            limits.enforce(self.e)
            self.e.srv.sync_devices()
            self.e.srv.sync_live()
        self.refresh()

    def restart(self):
        st = store.from_disk(json.loads(json.dumps(store.to_disk(panel.store.snapshot()))))
        panel.store.mutate(lambda s: (s.clear(), s.update(st)))
        self.refresh()

    def out(self, pk):
        return groups.rec(self.st(), pk).get("outbound") or "inherit"

    def no_space(self, t):
        """Файл сервера t не записывается: место кончилось."""
        def f(fs):
            raise OSError(28, "No space left on device")
        p = mock.patch.object(t, "write_files", f, create=True)
        p.start()
        self.addCleanup(p.stop)
        return p


class WaitTest(Base):
    """Ю1.01, Ю1.03: ждущее правил включает только конец прохода."""

    def setUp(self):
        super().setUp()
        self.cid, _ = self.ivan("block")
        self.refresh()

    def more(self, who=None):
        return api.add_device(Req({"name": "ТВ", "proto": "wg"}), who or self.cid)["public_key"]

    def test_added_to_a_disabled_client(self):
        api.edit_user(Req({"enabled": False}), self.cid)
        pk = self.more()
        api.edit_user(Req({"enabled": True}), self.cid)
        self.assertFalse(self.dev(pk)["enabled"])
        self.assertTrue(groups.client_on(self.st(), self.cid))
        self.passes(1)
        self.assertTrue(self.dev(pk)["enabled"])
        self.assertNotIn("wait", self.st()["devices"][pk])

    def test_enabled_again_while_waiting(self):
        pk = self.more()
        api.edit_user(Req({"enabled": True}), self.cid)
        self.assertFalse(self.dev(pk)["enabled"])
        self.passes(1)
        self.assertTrue(self.dev(pk)["enabled"])

    def test_the_device_itself_off_and_on(self):
        pk = self.more()
        api.edit_user(Req({"enabled": False}), pk)
        self.assertFalse(groups.waits(self.st(), pk))           # отключили — в панели оно «отключено», а не «ждёт»
        api.edit_user(Req({"enabled": True}), pk)
        self.assertFalse(self.dev(pk)["enabled"])
        self.passes(1)
        self.assertTrue(self.dev(pk)["enabled"])

    def test_the_limit_raised(self):
        api.apply_limits(self.cid, None, 10, "month")
        self.spend(self.cid, 100)
        self.passes(1)
        self.assertFalse(groups.client_on(self.st(), self.cid))
        pk = self.more()
        api.apply_limits(self.cid, None, 10 ** 9, "month")
        self.assertFalse(self.dev(pk)["enabled"])
        self.passes()
        self.assertTrue(self.dev(pk)["enabled"])

    def test_disabled_while_waiting_stays_disabled(self):
        pk = self.more()
        api.edit_user(Req({"enabled": False}), self.cid)
        self.passes()
        self.assertFalse(self.dev(pk)["enabled"])
        self.assertFalse(self.st()["devices"][pk].get("off"))
        api.edit_user(Req({"enabled": True}), self.cid)
        self.assertTrue(self.dev(pk)["enabled"])                 # правила с его адресом давно стоят

    def test_all_devices_wait(self):
        one = self.add("Анна")["public_key"]
        api.put_client(Req({"outbound": "block"}), one)
        api.edit_user(Req({"enabled": False}), one)
        pk = api.device_proto(Req({"proto": "wg"}), one)["public_key"]
        who = groups.of(self.st(), pk)
        api.edit_user(Req({"enabled": True}), who)
        self.assertFalse(self.dev(pk)["enabled"])
        self.passes()
        self.assertTrue(self.dev(pk)["enabled"])
        self.assertEqual(groups.of(self.st(), pk), pk)
        self.assertEqual(self.out(pk), "block")

    def test_joined_disabled_waits_too(self):
        """«Из клиентов» к отключённому: до прохода его адрес в правилах — с прежним, своим выходом."""
        guest = self.add("Гость")["public_key"]
        api.edit_user(Req({"enabled": False}), self.cid)
        api.add_device(Req({"from": guest}), self.cid)
        api.edit_user(Req({"enabled": True}), self.cid)
        self.assertFalse(self.dev(guest)["enabled"])
        self.passes()
        self.assertTrue(self.dev(guest)["enabled"])

    def test_detached_while_waiting(self):
        pk = self.more()
        api.detach_device(Req({}), pk)                          # READY_SECS = 0: проход дольше срока
        self.assertFalse(self.dev(pk)["enabled"])
        self.assertEqual(self.out(pk), "block")
        self.passes()
        self.assertTrue(self.dev(pk)["enabled"])
        self.assertEqual(groups.of(self.st(), pk), pk)          # обычный клиент с одним устройством
        self.assertEqual(self.out(pk), "block")

    def test_detached_from_a_disabled_client(self):
        api.edit_user(Req({"enabled": False}), self.cid)
        pk = self.more()
        api.detach_device(Req({}), pk)
        self.passes()
        self.assertFalse(self.dev(pk)["enabled"])
        self.assertEqual(groups.of(self.st(), pk), pk)

    def test_ordinary_clients_do_not_wait(self):
        pk = self.add("Глеб")["public_key"]
        self.assertTrue(self.dev(pk)["enabled"])
        again = api.add_device(Req({"name": "ТВ", "proto": "awg"}), pk)["public_key"]        # «как у всех» — ждать нечего
        self.assertTrue(self.dev(again)["enabled"])


class LiveTest(Base):
    """Ю1.11: кого сервер пускает на самом деле, сверяется каждый проход."""

    def setUp(self):
        super().setUp()
        self.live, self.syncs = {}, []
        for p, t in (("awg", self.e.target), ("wg", self.wg)):
            self.live[p] = {x.public_key: {} for x in self.e.srv.load(t)[0].peers if x.enabled}

            def sync(sc, p=p):
                self.syncs.append(p)
                self.live[p] = {x.public_key: {} for x in sc.peers if x.enabled}
            for a, f in (("sync", sync), ("dump", lambda p=p: copy.deepcopy(self.live[p]))):
                q = mock.patch.object(t, a, f, create=True)
                q.start()
                self.addCleanup(q.stop)
        self.refresh()

    def cut(self, fn, *a):
        """Панель убита между записью файла и командой работающему серверу; запущена снова."""
        class Kill(BaseException):
            pass

        def die(*_a, **_kw):
            raise Kill
        with mock.patch.object(self.e.target, "sync", die), mock.patch.object(self.wg, "sync", die), self.assertRaises(Kill):
            fn(*a)
        self.restart()

    def both(self):
        for p, t in (("awg", self.e.target), ("wg", self.wg)):
            self.assertEqual(set(self.live[p]), {x.public_key for x in self.e.srv.load(t)[0].peers if x.enabled}, p)

    def test_deleted(self):
        for proto in ("awg", "wg"):
            pk = api.add_user(Req({"name": "Анна", "proto": proto}))["public_key"]
            api.put_client(Req({"outbound": "block"}), pk)
            self.cut(api.del_user, Req({}), pk)
            self.assertIn(pk, self.live[proto])                 # сервер ещё пускает
            self.passes(1)
            self.assertNotIn(pk, self.live[proto])
            self.both()

    def test_disabled_by_hand_and_by_the_limit(self):
        pk = self.add("Анна")["public_key"]
        self.cut(api.edit_user, Req({"enabled": False}), pk)
        self.passes(1)
        self.assertNotIn(pk, self.live["awg"])
        api.edit_user(Req({"enabled": True}), pk)
        self.passes(1)
        api.apply_limits(pk, None, 10, "month")
        self.spend(pk, 100)
        self.refresh()
        self.cut(limits.enforce, self.e)
        self.passes(1)
        self.assertNotIn(pk, self.live["awg"])

    def test_the_old_key_after_protocol(self):
        pk = self.add("Анна")["public_key"]
        api.put_client(Req({"outbound": "block"}), pk)
        self.passes()

        class Kill(BaseException):
            pass

        def die(sc):
            raise Kill                                          # новый ключ уже на своём сервере, прежний убран только из файла
        with mock.patch.object(self.e.target, "sync", die), self.assertRaises(Kill):
            api.device_proto(Req({"proto": "wg"}), pk)
        self.restart()
        self.assertIn(pk, self.live["awg"])
        self.passes()
        self.assertNotIn(pk, self.live["awg"])
        self.both()

    def test_added(self):
        self.cut(api.add_user, Req({"name": "Новый"}))
        self.passes(1)
        self.both()

    def test_nothing_differs_no_commands(self):
        self.add("Анна")
        self.passes()
        self.syncs.clear()
        self.passes(4)
        self.assertEqual(self.syncs, [])

    def test_the_same_difference_is_not_applied_every_pass(self):
        """Ключ, который сервер не берёт: передавать файл каждые пять секунд незачем."""
        self.live["awg"]["чужой"] = {}
        with mock.patch.object(self.e.target, "sync", lambda sc: self.syncs.append("awg")):
            self.passes(5)
            self.assertEqual(self.syncs, ["awg"])
            with mock.patch.object(users, "LIVE_RETRY", 0):
                self.passes(1)
            self.assertEqual(self.syncs, ["awg", "awg"])

    def test_a_silent_server_is_left_alone(self):
        def broken():
            raise system.SysError("awg show: timeout")
        with mock.patch.object(self.e.target, "dump", broken):
            self.passes()
        self.assertEqual(self.syncs, [])

    def test_the_pass_does_it(self):
        self.live["awg"]["чужой"] = {}
        with mock.patch.object(lists, "_fetch", side_effect=OSError("offline")), mock.patch.object(self.e.srv, "sync_live") as f:
            self.e.reconcile()
        f.assert_called()


class GhostTest(Base):
    """Ю1.04: устройство, которого нет ни на одном сервере."""

    def drop(self, t, *pks):
        """Удалили мимо панели; → чтобы вернуть."""
        sc, rows = self.e.srv.load(t)
        gone = [p for p in sc.peers if p.public_key in pks]
        sc.peers = [p for p in sc.peers if p.public_key not in pks]
        t.write_file(t.conf_path, sc.render())
        return gone

    def view(self, who):
        v = api_state._state_view()
        row = next(x for x in groups.people(self.st(), self.e.clients) if x["id"] == groups.of(self.st(), who))
        return len(v["groups"][groups.of(self.st(), who)]["devices"]), len(row["devs"]), row["group"]

    def test_a_cut_off_add(self):
        one = self.add("Анна")["public_key"]
        api.put_client(Req({"outbound": "block"}), one)
        with mock.patch.object(self.e.srv, "_write", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            api.add_device(Req({"name": "ТВ", "proto": "awg"}), one)
        self.restart()
        self.passes()
        self.assertEqual(self.view(one), (1, 1, False))
        api.del_user(Req({}), one)                              # последнее видимое — вместе с ним уходит весь клиент
        st = self.st()
        self.assertFalse(st.get("groups") or st.get("devices"))
        self.assertEqual([s for s in st["shares"].values() if groups.is_cid(s["pk"])], [])
        self.assertFalse([k for k in st["clients"] if groups.is_cid(k)])

    def test_the_key_comes_back(self):
        """Ключ вернули в файл сервера — это снова устройство своего клиента, с его «Блокировать»."""
        cid, pks = self.ivan("block")
        self.passes()
        t = self.e.target
        gone = self.drop(t, pks[0])
        self.passes()
        self.assertEqual(self.view(pks[1]), (2, 2, True))
        self.assertTrue(self.st()["devices"][pks[0]]["gone"])
        self.restart()
        self.assertTrue(self.st()["devices"][pks[0]]["gone"])   # и после перезапуска панели
        sc, _ = self.e.srv.load(t)
        sc.peers += gone
        t.write_file(t.conf_path, sc.render())
        self.refresh()
        self.assertEqual((groups.of(self.st(), pks[0]), self.out(pks[0])), (cid, "block"))
        self.passes()
        self.assertEqual(self.view(pks[1]), (3, 3, True))
        self.assertNotIn("gone", self.st()["devices"][pks[0]])

    def test_a_server_that_is_not_read(self):
        """Файл сервера не прочитался — его устройства не лишние."""
        cid, pks = self.ivan("block")
        self.passes()
        real = self.e.srv._list_one

        def one(srv, names, proto, live_from=False):
            if proto == "wg":
                raise users.UserError("err.not_found")
            return real(srv, names, proto, live_from)
        with mock.patch.object(self.e.srv, "_list_one", one):
            self.passes()
        self.assertFalse(any(d.get("gone") for d in self.st()["devices"].values()))

    def test_no_place_taken_and_not_counted_as_on(self):
        cid, pks = self.ivan("block")
        self.passes()
        self.drop(self.e.target, pks[0])
        self.passes()
        with mock.patch.object(groups, "DEVICES_MAX", 3):
            api.add_device(Req({"name": "ТВ", "proto": "awg"}), cid)
            self.assertEqual(self.key(api.add_device, Req({"name": "Ещё", "proto": "awg"}), cid)[0], "err.bad_value")
        st = self.st()
        for d in st["devices"].values():
            if not d.get("gone"):
                d["off"] = True
        self.assertFalse(groups.client_on(st, cid))             # все видимые отключены — и клиент отключён


class RenameTest(Base):
    """Ю1.05."""

    def test_right_after_detach(self):
        cid, pks = self.ivan("block")
        api.detach_device(Req({}), pks[1])
        api.edit_user(Req({"name": "Пётр"}), cid)
        names = {x["public_key"]: x["name"] for x in self.e.srv.list_clients(self.e.target)}
        self.assertEqual([names[k] for k in pks], ["Пётр · Телефон", "Иван · Роутер", "Пётр · Браузер"])
        self.assertEqual(groups.title(self.st(), cid), "Пётр")

    def test_a_number_that_is_no_more(self):
        self.assertEqual(self.key(api.edit_user, Req({"name": "Пётр"}), "c_nobody")[0], "err.client_gone")

    def test_detached_twice_and_switched(self):
        cid, pks = self.ivan("block")
        old = self.e.clients
        api.detach_device(Req({}), pks[1])
        self.e.clients = old                                    # список прошлого прохода
        self.assertEqual(self.key(api.detach_device, Req({}), pks[1])[0], "err.not_found")
        self.e.srv.set_device(pks[1], False)                    # вкладка ещё считает его устройством Ивана
        self.assertFalse(self.dev(pks[1])["enabled"])

    def test_the_list_follows_at_once(self):
        cid, pks = self.ivan("block")
        api.detach_device(Req({}), pks[1])
        self.assertNotIn("client", next(x for x in self.e.clients if x["public_key"] == pks[1]))
        api.add_device(Req({"from": pks[1]}), cid)
        self.assertEqual(next(x for x in self.e.clients if x["public_key"] == pks[1])["client"], cid)


class ProtoTest(Base):
    """Ю1.07: место кончилось посреди «Протокола»."""

    def nth(self, k):
        real, n = panel.store.mutate, [0]

        def mutate(fn):
            n[0] += 1
            if n[0] == k:
                raise OSError(28, "No space left on device")
            return real(fn)
        return mock.patch.object(panel.store, "mutate", mutate)

    def test_one_of_the_keys_always_stays(self):
        for dev in (False, True):
            for k in range(1, 7):
                with self.subTest(device=dev, write=k):
                    if dev:
                        _, pks = self.ivan("block")
                    else:
                        pks = [self.add("Анна")["public_key"]]
                        api.put_client(Req({"outbound": "block"}), pks[0])
                    self.passes()
                    was = {x["public_key"] for x in self.e.clients}
                    with self.nth(k):
                        try:
                            api.device_proto(Req({"proto": "wg"}), pks[0])
                        except Exception:  # noqa: BLE001 — отказ: прежнее на месте
                            pass
                    self.passes(3)
                    now = {x["public_key"]: x for x in self.e.clients}
                    mine = [x for pk, x in now.items() if pk == pks[0] or pk not in was]
                    self.assertEqual(len(mine), 1)
                    self.assertTrue(mine[0]["enabled"])
                    self.assertEqual(self.out(mine[0]["public_key"]), "block")
                    api.del_user(Req({}), groups.of(self.st(), mine[0]["public_key"]))
                    self.assertFalse(self.st().get("groups") or self.st().get("devices"))


class SickServerTest(Base):
    """Ю1.08: один сервер отказывает."""

    def setUp(self):
        super().setUp()
        self.cid, self.pks = self.ivan("block")
        self.passes()

    def servers(self):
        return {"awg": self.e.target, "wg": self.wg, "socks": self.e.target.socks}

    def off_on(self, off, on, refuse):
        for i, (p, t) in enumerate(self.servers().items()):
            with self.subTest(server=p):
                q = self.no_space(t if p != "socks" else system.server_of(self.e.target, "socks"))
                refuse(off)
                self.assertEqual(self.on(*self.pks), [x == i for x in range(3)])       # на остальных — отключено
                self.assertFalse(groups.client_on(self.st(), self.cid))
                try:
                    self.passes()
                except OSError:
                    pass
                self.assertTrue(self.st()["devices"][self.pks[i]].get("late"))
                self.restart()                                  # панель перезапустили — помнит
                self.assertTrue(self.st()["devices"][self.pks[i]].get("late"))
                q.stop()
                self.passes()
                self.assertEqual(self.on(*self.pks), [False] * 3)
                self.assertFalse(any(d.get("off") or d.get("late") for d in self.st()["devices"].values()))
                on()
                self.passes()
                self.assertEqual(self.on(*self.pks), [True] * 3)

    def test_the_button(self):
        def refuse(off):
            with self.assertRaises((HTTPError, MsgError, OSError)):
                off()
        self.off_on(lambda: api.edit_user(Req({"enabled": False}), self.cid), lambda: api.edit_user(Req({"enabled": True}), self.cid), refuse)

    def test_the_limit(self):
        self.spend(self.cid, 100)

        def off():
            api.apply_limits(self.cid, None, 10, "month")
            self.refresh()
            limits.enforce(self.e)
        self.off_on(off, lambda: api.apply_limits(self.cid, None, 10 ** 9, "month"), lambda f: f())

    def test_others_are_not_told_about_it(self):
        """Сервер, который не прочитался, чужим клиентам не мешает."""
        anna = self.add("Анна")["public_key"]
        real = self.e.srv.load

        def load(t, names=True):
            if t is self.wg:
                raise users.UserError("err.not_found")
            return real(t, names)
        with mock.patch.object(self.e.srv, "load", load):
            self.assertEqual(self.e.srv.set_enabled_many({anna: False}), {anna})

    def test_new_devices_on_healthy_servers(self):
        a, w = (api.add_device(Req({"name": p, "proto": p}), self.cid)["public_key"] for p in ("awg", "wg"))
        q = self.no_space(self.e.target)
        with self.assertRaises(OSError):
            self.passes(1)
        self.assertEqual(self.on(a, w), [False, True])
        self.assertTrue(self.st()["devices"][a]["wait"])
        q.stop()
        self.passes()
        self.assertEqual(self.on(a, w), [True, True])


if __name__ == "__main__":
    unittest.main()

"""Этап 2.2, часть 3б 1.27.0: режим хоста на настоящей сети (tests/host_e2e.py) — что нашлось и исправлено.

Пересылка и NAT из PostUp серверов на хосте стираются и сбросом одних правил iptables (`iptables -F`, `iptables -t nat -F`):
таблица панели при этом на месте, и проход этого не видел — проверял только после сброса всех правил (Л1.05). Docker ставит
пересылке DROP: клиенты обоих серверов (AmneziaWG и WireGuard) оставались без интернета — и «Напрямую», и через выходы, —
пока службы не перезапустят. Теперь проход раз в HOST_NAT_EVERY проверяет их у поднятых серверов (`Engine._host_nat_watch`).
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="awgr-t3b-"))
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test")

from app import awgserver, engine  # noqa: E402
from app.engine import Engine  # noqa: E402


def _harness(test):
    from tests import test_v121f
    o = test_v121f.ReconcileOrderTest("test_pass_sets_ip_rules")
    o.setUp()
    test.addCleanup(o.doCleanups)
    o.t.kind, o.t.key = "host", "host:awg0"
    o.t.is_up.return_value = True
    o.t.starting.return_value = False
    o.t.wg = None
    return o


class HostNatWatchTest(unittest.TestCase):
    """Проход в режиме хоста проверяет пересылку и NAT PostUp раз в HOST_NAT_EVERY и без сброса таблицы панели."""

    def passes(self, o, n=1):
        # сервер WireGuard проход берёт из своей службы (_sync_wg_host): здесь — тот, что задал тест
        with mock.patch.object(o.e, "_host_nat_back") as back, mock.patch.object(o.e, "_addr_pass"), \
                mock.patch.object(o.e, "_sync_wg_input"):
            for _ in range(n):
                o.reconcile(o.t)
        return back

    def test_rules_flushed_while_the_table_stays(self):
        o = _harness(self)
        back = self.passes(o)                       # новая цель: как раньше — проверка сразу
        self.assertEqual(back.call_count, 1)
        back = self.passes(o, 2)                    # та же цель, таблица на месте, срок не вышел — не чаще
        back.assert_not_called()
        o.e._nat_watch_at = 0.0                     # прошло HOST_NAT_EVERY
        back = self.passes(o)
        back.assert_called_once_with(o.t)
        self.assertGreater(o.e._nat_watch_at, 0.0)

    def test_both_servers(self):
        o = _harness(self)
        self.passes(o)
        w = mock.Mock()
        w.is_up.return_value, w.starting.return_value = True, False
        o.t.wg = w
        o.e._nat_watch_at = 0.0
        back = self.passes(o)
        self.assertEqual([c.args[0] for c in back.call_args_list], [o.t, w])

    def test_not_while_a_service_starts(self):
        """У3: PostUp у запускающейся службы ещё идёт — правила встали бы дважды."""
        o = _harness(self)
        self.passes(o)
        w = mock.Mock()
        w.is_up.return_value, w.starting.return_value = True, True
        o.t.wg = w
        o.e._nat_watch_at = 0.0
        back = self.passes(o)
        self.assertEqual([c.args[0] for c in back.call_args_list], [o.t])

    def test_not_when_its_server_is_down(self):
        """Сервер лежит (службу остановили, интерфейса нет): его PostDown уже убрал правила — ставить нечего."""
        o = _harness(self)
        self.passes(o)
        w = mock.Mock()
        w.is_up.return_value, w.starting.return_value = False, False
        o.t.wg = w
        o.e._nat_watch_at = 0.0
        back = self.passes(o)
        self.assertEqual([c.args[0] for c in back.call_args_list], [o.t])

    def test_not_in_container_mode(self):
        o = _harness(self)
        o.t.kind, o.t.key = "container", "container:amnezia-awg2:4242:a"
        with mock.patch.object(o.e, "_host_nat_watch") as watch, mock.patch.object(o.e, "_addr_pass"):
            o.reconcile(o.t)
        watch.assert_not_called()

    def test_every_minute(self):
        self.assertLessEqual(engine.HOST_NAT_EVERY, 60)
        self.assertGreaterEqual(engine.HOST_NAT_EVERY, 10)


class AfterIptablesFlushTest(unittest.TestCase):
    """`iptables -F`: правила PostUp сервера стёрты, таблица панели на месте — проверка их возвращает (поддельный iptables:
    правила — строками в файле, как в test_v126_l2.HostNatAfterFlushTest)."""

    def test_put_back_by_the_watch(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        b = os.path.join(d, "bin")
        os.makedirs(b)
        with open(os.path.join(b, "iptables"), "w") as f:
            f.write('#!/usr/bin/env bash\nr=$(echo " $* " | sed -E "s/ -(A|I|C) / X /; s/ X ([A-Z]+) [0-9]+ / X \\1 /")\n'
                    f'case " $* " in *" -C "*) grep -qxF "$r" "{d}/rules"; exit $? ;; esac\n'
                    f'echo "$r" >> "{d}/rules"\n')
        with open(os.path.join(b, "ip"), "w") as f:
            f.write("#!/bin/sh\necho 'default via 192.0.2.1 dev eth0 proto static'\n")
        for n in ("iptables", "ip"):
            os.chmod(os.path.join(b, n), 0o755)
        up, _ = awgserver.nat_hooks("10.8.2.0/24")

        class W:
            kind, iface, conf_path = "host", "awgw0", "/opt/awg-router/awg-server/wg/awgw0.conf"

            def read_file(self, p):
                return f"[Interface]\nAddress = 10.8.2.1/24\nPostUp = {up}\n"

            def native(self, cmd, **kw):
                return subprocess.run(cmd, capture_output=True, text=True,
                                       env={**os.environ, "PATH": f"{b}:{os.environ['PATH']}"})

            def is_up(self):
                return True

            def starting(self):
                return False
        w = W()

        class T(W):
            iface, wg = "awg0", w

            def read_file(self, p):
                return "[Interface]\nAddress = 10.8.1.1/24\nPostUp = " + awgserver.nat_hooks("10.8.1.0/24")[0] + "\n"
        e = Engine.__new__(Engine)
        e.event, e.sni, e.sox = mock.Mock(), None, None
        e._host_nat_watch(T())
        with open(os.path.join(d, "rules")) as f:
            rules = f.read()
        self.assertEqual(rules.count("\n"), 6)                          # три правила у каждого сервера
        self.assertIn(" X FORWARD -i awgw0 -j ACCEPT ", rules)
        self.assertIn(" -t nat X POSTROUTING -s 10.8.2.0/24 -o eth0 -j MASQUERADE ", rules)
        self.assertEqual([c.args[1].key for c in e.event.call_args_list], ["ev.host_nat_back"] * 2)
        open(os.path.join(d, "rules"), "w").close()                     # iptables -F (и -t nat -F)
        e._host_nat_watch(T())                                          # срок не вышел
        self.assertEqual(os.path.getsize(os.path.join(d, "rules")), 0)
        e._nat_watch_at = 0.0
        e._host_nat_watch(T())
        with open(os.path.join(d, "rules")) as f:
            self.assertEqual(f.read(), rules)


if __name__ == "__main__":
    unittest.main()

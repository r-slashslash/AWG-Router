"""Исправления проверки Я, чат 3г — клиенты чужого приложения и сеть за роутером-клиентом (Я6б.01, 02, 03, 13, 14, Я14.10, 11, Я13а.01).
Файл сервера правит и приложение: режет текст по «[» и дописывает в конец — таблица всех таких правок здесь целиком, и для файлов, которые
писала 1.26.0. Сеть за клиентом идёт туда же, куда он сам: у правил ядра, посредника, DNS, учёта, пределов и обрыва соединений — одна таблица
(app/behind.py); настоящий проход — в настоящем ядре (root, `unshare -n`). Каждый тест красный без своего исправления."""
import asyncio
import contextlib
import ipaddress
import itertools
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import awgserver, behind, config, ctflush, dnsproxy, nftgen, panel, protos, shaping, sniproxy, socksbox, socksout, system, traffic, users  # noqa: E402

import sox_net  # noqa: E402
import test_v127_router as tr  # noqa: E402
import test_v127_s31e as e31  # noqa: E402
import test_v127_s31f as f31  # noqa: E402
import test_v127_s31g as g31  # noqa: E402
import test_v127_s32c as s32c  # noqa: E402

INNER = os.environ.get("AWGR_YA3D_INNER")
PREV = os.environ.get("AWGR_PREV_SRC")
KEYS = [c * 42 + "A=" for c in "BCDE"]
NEW = "Z" * 42 + "A="
LAN, PC = "192.168.77.0/24", "192.168.77.5"


# ================================================================================================ Я6б.01–03: файл правит и приложение
def app_removes(text, pk):
    """Как приложение убирает клиента: разрезать по «[», выбросить кусок с его ключом, склеить (clientManagementModel.cpp)."""
    parts = [x for x in text.split("[") if x]
    parts.remove(next(x for x in parts if pk in x))
    return "[" + "[".join(parts)


def app_ip(text):
    """Какой адрес приложение даст новому: следующий за последним, который оно нашло в файле (getIpsFromConf — и в строках с решёткой)."""
    last = int(ipaddress.ip_address(re.findall(r"AllowedIPs = (\d+\.\d+\.\d+\.\d+)", text)[-1]))
    return str(ipaddress.ip_address(last + {254: 3, 255: 2}.get(last & 255, 1)))


def app_adds(text, pk, ip="10.8.1.9"):
    """Как дописывает нового: в конец, без пустой строки перед ним (wireguardConfigurator.cpp)."""
    return text + f"[Peer]\nPublicKey = {pk}\nPresharedKey = p\nAllowedIPs = {ip}/32\n\n"


def awg(text):
    """Кого пустит сервер с этим файлом, или почему не запустится (config.c)."""
    sec, peers = None, []
    for ln in text.splitlines():
        ln = ln.split("#")[0].strip()
        if not ln:
            continue
        if ln.startswith("["):
            sec = ln
            if ln == "[Peer]":
                peers.append({})
            continue
        k, v = (x.strip() for x in ln.split("=", 1))
        if sec == "[Peer]":
            if not v or k == "PublicKey" and k in peers[-1]:
                return f"Line unrecognized: {ln}"
            peers[-1][k] = v
    return "A peer is missing a public key" if any("PublicKey" not in p for p in peers) else sorted(p["PublicKey"] for p in peers)


def old_render(sc):
    """Файл, каким его писала 1.26.0: по порядку, у блока отключённого конца нет."""
    out = ["[Interface]", *(f"{k} = {v}" for k, v in sc.iface), *(f"# {k} = {v}" for k, v in sc.commented.items()), ""]
    for p in sc.peers:
        rows = [("PublicKey", p.public_key), ("PresharedKey", p.psk), ("AllowedIPs", p.allowed_ips)]
        out += ["[Peer]", *(f"{k} = {v}" for k, v in rows)] if p.enabled else ["#awgr:disabled", "# [Peer]", *(f"# {k} = {v}" for k, v in rows)]
        out.append("")
    return "\n".join(out)


def cases(render):
    """Все сочетания «включён — отключён» у четверых и всё, что делает с файлом приложение: (что, файл, кто должен быть и включён ли)."""
    for mask in itertools.product((True, False), repeat=len(KEYS)):
        sc = awgserver.ServerConf([("PrivateKey", "x"), ("Address", "10.8.1.0/24"), ("ListenPort", "51820"), ("Jc", "4")], {"I1": "<b 0x01>"},
                                  [awgserver.Peer(k, "p", f"10.8.1.{i + 1}/32", enabled=on) for i, (k, on) in enumerate(zip(KEYS, mask))])
        text, want = render(sc), dict(zip(KEYS, mask))
        yield (mask, "as it is"), text, want
        yield (mask, "added"), app_adds(text, NEW), {**want, NEW: True}
        for pk in KEYS:
            yield (mask, "removed " + pk[0]), app_removes(text, pk), {k: on for k, on in want.items() if k != pk}


def who(text):
    return {p.public_key: p.enabled for p in awgserver.parse(text).peers}


def on(want):
    return sorted(k for k, v in want.items() if v)


class ForeignAppTest(unittest.TestCase):
    def test_whatever_the_app_does(self):
        """Наш файл после любой правки приложения: сервер его берёт, и панель видит всех, кем они были."""
        n = 0
        for what, text, want in cases(awgserver.ServerConf.render):
            self.assertEqual((awg(text), who(text)), (on(want), want), what)
            n += 1
        self.assertEqual(n, 96)

    def test_a_file_of_the_previous_release(self):
        """Файл 1.26.0, и уже порезанный: никто не потерян и не отключён; переписанный (stale) — верный, и второй раз не переписывается."""
        for what, text, want in cases(old_render):
            sc = awgserver.parse(text)
            self.assertEqual(who(text), want, what)
            self.assertEqual({p.public_key: p.allowed_ips for p in sc.peers},
                             {k: f"10.8.1.{[*KEYS, None, None, None, None, NEW].index(k) + 1}/32" for k in want}, what)
            self.assertEqual(awgserver.stale(text, sc), "awgr:disabled" in text or isinstance(awg(text), str), what)
            out = sc.render()
            self.assertEqual((awg(out), who(out), awgserver.stale(out, awgserver.parse(out))), (on(want), want, False), what)

    def test_the_app_picks_a_free_address(self):
        """Приложение берёт адрес после последнего в файле и занят ли он, не смотрит: с отключёнными впереди он достался бы новому от
        отключённого. Любая череда правок панели и приложения — двух клиентов на одном адресе нет, и файл всякий раз верен."""
        rnd, n = random.Random(127), 0
        for _ in range(150):
            conf = awgserver.ServerConf([("PrivateKey", "x"), ("Address", "10.8.1.0/24"), ("Jc", "4")])
            text, want = conf.render(), {}
            for step in range(25):
                sc, k = awgserver.parse(text), rnd.choice(sorted(want)) if want else None
                what = rnd.choice(["panel+", "app+", "app+", "app-", "app-", "off", "off", "on"])
                if what == "panel+" or not k:
                    k = f"{step:02d}" + "P" * 40 + "A="
                    sc.peers.append(awgserver.Peer(k, "p", sc.next_ip() + rnd.choice(["/32", "/32, 192.168.7.0/24"])))
                    text = sc.render()
                    want[k] = True
                elif what == "app+":
                    k, ip = f"{step:02d}" + "Q" * 40 + "A=", app_ip(text)
                    self.assertNotIn(ip, {p.ip for p in sc.peers}, text)
                    text = app_adds(text, k, ip)
                    want[k], n = True, n + 1
                elif what == "app-":
                    text = app_removes(text, k)
                    if not want.pop(k):                 # от отключённого остаётся обрывок «#awgr:disabled / # [end]» — ничей и безвредный
                        self.assertEqual((who(text), awg(text)), (want, on(want)), text)
                        text = awgserver.parse(text).render()
                else:
                    want[k] = sc.peer(k).enabled = what == "on"
                    text = sc.render()
                self.assertEqual((who(text), awg(text)), (want, on(want)), text)
                self.assertFalse(awgserver.has_notes(text), text)
        self.assertGreater(n, 500)

    def test_the_end_of_the_subnet(self):
        """Занят .254: дальше приложение ушло бы в соседнюю подсеть — вместо этого первый свободный; мест нет вовсе — как есть."""
        P = awgserver.Peer
        iface = [("PrivateKey", "x"), ("Address", "10.8.1.0/24"), ("Jc", "4")]
        for used, want in (([1, 2, 254, 3], "10.8.1.4"), ([254, 5, 1], "10.8.1.2"), ([253, 1], "10.8.1.254")):
            for off in ((), used[:1], used[-1:], used):
                text = awgserver.ServerConf(iface, {}, [P(KEYS[i], "p", f"10.8.1.{x}/32", enabled=x not in off) for i, x in enumerate(used)]).render()
                self.assertEqual(app_ip(text), want, (used, off))
        full = awgserver.ServerConf(iface, {}, [P(f"{x:03d}" + "P" * 39 + "A=", "p", f"10.8.1.{x}/32", enabled=x > 1) for x in range(254, 0, -1)])
        self.assertNotIn(awgserver.LAST_MARK, full.render())
        small = [("PrivateKey", "x"), ("Address", "10.8.1.0/29"), ("Jc", "4")]
        self.assertEqual(app_ip(awgserver.ServerConf(small, {}, [P(KEYS[0], "p", "10.8.1.7/32"), P(KEYS[1], "p", "10.8.1.1/32")]).render()), "10.8.1.2")
        # адрес не из подсети сервера старшим не бывает
        self.assertEqual(app_ip(awgserver.ServerConf(iface, {}, [P(KEYS[0], "p", "192.168.9.9/32"), P(KEYS[1], "p", "10.8.1.2/32")]).render()), "10.8.1.3")
        # первый свободный ищется один раз на файл, а не на клиента
        with mock.patch.object(awgserver.ServerConf, "next_ip", autospec=True, side_effect=awgserver.ServerConf.next_ip) as f:
            awgserver.ServerConf(iface, {}, [P(k, "p", f"10.8.1.{x}/32") for k, x in zip(KEYS, (254, 5, 6, 7))]).render()
        self.assertEqual(f.call_count, 1)

    def test_only_the_file_the_app_edits(self):
        """WireGuard и SOCKS5 приложение не правит, и по порядку — лишнего в файле нет; с тысячей клиентов — не дольше прежнего."""
        P = awgserver.Peer
        late = [P(KEYS[0], "p", "10.8.1.7/32"), P(KEYS[1], "p", "10.8.1.2/32")]
        off = [P(KEYS[2], "p", "10.8.1.9/32", enabled=False), P(KEYS[3], "p", "10.8.1.8/32", enabled=False), P(KEYS[0], "p", "10.8.1.7/32", enabled=False)]
        net = [P(KEYS[1], "p", "10.8.1.2/32"), P(KEYS[0], "p", "10.8.1.7/32, 192.168.7.0/24")]
        for iface, peers, want in (([("Jc", "4")], late, 1), ([("Jc", "4")], late[::-1], 0), ([], late, 0), ([("Jc", "4")], off, 1), ([("Jc", "4")], off[::-1], 0), ([("Jc", "4")], net, 0)):
            sc = awgserver.ServerConf([("PrivateKey", "x"), ("Address", "10.8.1.0/24"), *iface], {}, peers)
            self.assertEqual(sc.render().count(awgserver.LAST_MARK), want)
        self.assertNotIn(awgserver.LAST_MARK, awgserver.ServerConf([("PrivateKey", "x"), ("Jc", "4")], {}, late).render())
        ours = awgserver.ServerConf([("PrivateKey", "x"), ("Address", "10.8.2.1/24")], {}, [late[0], off[0], late[1]])
        self.assertEqual(ours.render(), old_render(ours))
        self.assertFalse(awgserver.stale(ours.render(), ours))
        sc = awgserver.ServerConf([("PrivateKey", "x"), ("Address", "10.8.0.0/16"), ("Jc", "4")], {},
                                  [P(f"{i:04d}" + "P" * 38 + "A=", "p", f"10.8.{9 - i // 250}.{i % 250 + 1}/32", enabled=i % 5 > 0) for i in range(2000)])
        t0 = time.process_time()
        sc.render()
        self.assertLess(time.process_time() - t0, 1)

    @unittest.skipUnless(PREV, "код прошлого выпуска — AWGR_PREV_SRC")
    def test_the_previous_release_reads_it(self):
        """После возврата на 1.26.0 файл понятен ей: отключённые — отключены."""
        texts = [(text, want) for _, text, want in cases(awgserver.ServerConf.render)]
        code = "import json,sys; sys.path.insert(0, sys.argv[1]); from app import awgserver as a; " \
               "print(json.dumps([{p.public_key: p.enabled for p in a.parse(t).peers} for t in json.load(sys.stdin)]))"
        r = subprocess.run([sys.executable, "-c", code, PREV], input=json.dumps([t for t, _ in texts]), capture_output=True, text=True,
                           env={**os.environ, "DATA_DIR": tempfile.mkdtemp()})
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        self.assertEqual(json.loads(r.stdout), [w for _, w in texts])

    def test_a_key_changed_by_hand(self):
        """Прежний ключ закрыт решёткой, а под ним — новый: клиент живой, и файл из-за этого не переписывать."""
        text = f"[Interface]\nPrivateKey = x\n\n[Peer]\n# PublicKey = {KEYS[0]}\nPublicKey = {KEYS[1]}\nAllowedIPs = 10.8.1.2/32\n"
        self.assertEqual(who(text), {KEYS[1]: True})
        self.assertFalse(awgserver.stale(text, awgserver.parse(text)))
        # и просто пустой [Peer] с подписью: не клиент, но сервер с ним не запустится
        text = f"[Interface]\nPrivateKey = x\n\n[Peer]\n# Anna = was here\n\n[Peer]\nPublicKey = {KEYS[1]}\n"
        self.assertEqual(who(text), {KEYS[1]: True})
        self.assertTrue(awgserver.stale(text, awgserver.parse(text)))
        # прежний ключ одного — не ключ пустого [Peer] после него
        text = f"[Interface]\nPrivateKey = x\n\n[Peer]\n# PublicKey = {KEYS[0]}\nPublicKey = {KEYS[1]}\n\n[Peer]\n# Anna = was here\n"
        self.assertEqual(who(text), {KEYS[1]: True})

    def test_lines_closed_by_hand(self):
        """Закрытые человеком строки у живого соседа отключённого — ни его ключа, ни его самого не меняют; пустых строк между клиентами нет — все на месте."""
        old = f"[Interface]\nPrivateKey = x\n\n#awgr:disabled\n# [Peer]\n# PublicKey = {KEYS[0]}\n# AllowedIPs = 10.8.1.1/32\n"
        live = f"PublicKey = {KEYS[1]}\n# PublicKey = {KEYS[2]}\nAllowedIPs = 10.8.1.2/32\n"
        self.assertEqual(who(old + "[Peer]\n" + live), {KEYS[0]: False, KEYS[1]: True})
        cut = f"[Interface]\nPrivateKey = x\n\n#awgr:disabled\n# [Peer]\nPublicKey = {KEYS[1]}\nAllowedIPs = 10.8.1.2/32\n# PersistentKeepalive = 25\n"
        self.assertEqual(who(cut), {KEYS[1]: True})
        self.assertEqual(who(old + f"# [Peer]\n# PublicKey = {KEYS[1]}\n"), {KEYS[0]: False, KEYS[1]: False})
        # клиента закрыли решётками, а «[Peer]» забыли: он отключён, и строка для приложения — не его настройка (включили бы — сервер её не взял бы)
        sc = awgserver.parse(f"[Interface]\nPrivateKey = x\nJc = 4\n\n[Peer]\n# PublicKey = {KEYS[0]}\n# AllowedIPs = 10.8.1.1/32\n{awgserver.LAST_MARK} AllowedIPs = 10.8.1.9/32\n")
        self.assertEqual([(p.public_key, p.enabled, p.allowed_ips, p.extra) for p in sc.peers], [(KEYS[0], False, "10.8.1.1/32", [])])

    def test_nobody_is_off(self):
        """Отключённых нет — файл такой же, каким был, до байта."""
        for _, text, want in cases(awgserver.ServerConf.render):
            if all(want.values()) and awgserver.DISABLED_MARK not in text:
                sc = awgserver.parse(text)
                self.assertEqual(sc.render().rstrip(), old_render(sc).rstrip())


class NoAddressTest(unittest.TestCase):
    def test_a_client_without_an_address(self):
        """Я6б.14: строки «AllowedIPs = » awg не берёт — вместе со всем файлом: нельзя было ни добавить, ни отключить никого."""
        sc = awgserver.parse(f"[Interface]\nPrivateKey = x\n\n[Peer]\nPublicKey = {KEYS[0]}\n\n[Peer]\nPublicKey = {KEYS[1]}\nAllowedIPs = 10.8.1.2/32\n")
        for text in (sc.render(), sc.stripped()):
            self.assertEqual((awg(text), text.count("AllowedIPs")), (sorted(KEYS[:2]), 1))
        sc.peers[0].enabled = False
        self.assertEqual(who(sc.render()), {KEYS[0]: False, KEYS[1]: True})


class OnceTest(unittest.TestCase):
    """Файл прежнего вида переписывается сам, когда панель увидела сервер (Engine.reconcile → upgrade_masking)."""

    def setUp(self):
        class Srv(system.HostTarget):
            read_file = lambda s, p: s.files.get(p)  # noqa: E731
            write_file = lambda s, p, text, mode=0o600: s.files.__setitem__(p, text)  # noqa: E731
            keep_copy = lambda s, p: s.files.__setitem__(p + ".before", s.files[p]) or p + ".before"  # noqa: E731
            sync = lambda s, sc: s.synced.append(sc)  # noqa: E731
        self.t = Srv.__new__(Srv)
        self.t.files, self.t.synced = {}, []
        self.t.conf_path, self.t.iface, self.t.kind = "/etc/awg0.conf", "awg0", "host"
        self.e = types.SimpleNamespace(lock=contextlib.nullcontext(), events=[], store=panel.store)
        self.e.event = lambda level, m: self.e.events.append(m.key)
        self.srv = users.ServerManager(self.e)

    def go(self, text):
        self.t.files["/etc/awg0.conf"] = text
        self.srv.upgrade_masking(self.t)
        return self.t.files["/etc/awg0.conf"]

    def test_rewritten_once(self):
        broken = next(t for (mask, what), t, _ in cases(old_render) if mask == (True, True, False, True) and what == "removed C")
        self.assertEqual(awg(broken), "A peer is missing a public key")
        for text, copy in ((next(t for (m, w), t, _ in cases(old_render) if m == (True, False, True, True)), False), (broken, True)):
            self.t.files.clear()
            self.e.events.clear()
            out = self.go(text)
            self.assertEqual((who(out), awg(out)), (who(text), on(who(text))))
            self.assertEqual("/etc/awg0.conf.before" in self.t.files, copy)         # решётки не от панели — и копия рядом
            self.assertEqual(self.e.events, ["ev.conf_notes_kept"] if copy else [])
            with mock.patch.object(type(self.t), "write_file", side_effect=AssertionError("второй раз")):
                self.assertEqual(self.go(out), out)
        self.assertEqual(self.t.synced, [])                 # клиенты те же: работающему серверу говорить нечего

    def test_others_are_left_alone(self):
        text = f"[Interface]\nPrivateKey = x\n\n### Client Anna\n[Peer]\nPublicKey = {KEYS[0]} # Anna\nAllowedIPs = 10.8.1.2/32\n"
        self.assertEqual(self.go(text), text)
        self.assertEqual(self.go("[Interface]\nPrivateKey = x\n"), "[Interface]\nPrivateKey = x\n")

    def test_the_running_server_does_not_write_it_back(self):
        """SaveConfig = true: awg-quick при остановке записал бы файл поверх — строка уходит, как при любой записи панели."""
        text = next(t for (m, w), t, _ in cases(old_render) if not m[0]).replace("[Interface]\n", "[Interface]\nSaveConfig = true\n")
        self.assertNotIn("SaveConfig", self.go(text))
        self.assertIn("ev.saveconfig_off", self.e.events)


# ================================================================================================ Я14.11, Я13а.01: чужой файрвол
class ForeignFirewallTest(unittest.TestCase):
    def test_ufw_does_not_answer(self):
        """ufw держит другая программа — порт не открыт, но восстановление копии (и запуск сервера) идёт дальше."""
        for hangs in ("status", "allow"):
            seen = []

            def native(cmd, **kw):
                seen.append(cmd[1])
                if cmd[1] == hangs:
                    raise subprocess.TimeoutExpired(cmd, 30)
                return subprocess.CompletedProcess(cmd, 0, "Status: active\n", "")
            with self.assertLogs("awgr.system", "WARNING") as log:
                system.open_firewall_udp(types.SimpleNamespace(native=native), 4242)
            self.assertEqual((seen[-1], "4242" in log.output[0]), (hangs, True))
        system.open_firewall_udp(types.SimpleNamespace(native=mock.Mock(side_effect=FileNotFoundError())), 4242)    # ufw нет — молча

    def test_no_ufw_or_it_is_off(self):
        for rc, out in ((127, ""), (0, "Status: inactive\n"), (1, "Status: active\n")):
            seen = []
            system.open_firewall_udp(types.SimpleNamespace(native=lambda cmd, **kw: seen.append((cmd, kw)) or subprocess.CompletedProcess(cmd, rc, out, "")), 4242)
            self.assertEqual(seen, [(["ufw", "status"], {"check": False})], (rc, out))

    def test_commands_run_for_real(self):
        """system.run — все команды панели: ввод доходит, отказ — ошибка, срок действует."""
        self.assertEqual(system.run(["cat"], input="правила").stdout, "правила")
        self.assertEqual(system.run(["true"]).returncode, 0)
        self.assertEqual(system.run(["false"], check=False).returncode, 1)
        with self.assertRaisesRegex(system.SysError, "sh -c.*: no way"):
            system.run(["sh", "-c", "echo no way >&2; exit 3"])
        with self.assertRaises(subprocess.TimeoutExpired):
            system.run(["sleep", "5"], timeout=0.1)

    def test_a_comment_in_an_old_encoding(self):
        """Чужое правило iptables с комментарием из старого «Блокнота»: порт SOCKS5 и порт обратного выхода открываются и с ним."""
        out = system.run(["printf", r"-A INPUT -m comment --comment \344\356\361\362\363\357 -j ACCEPT\nAWGR\n"]).stdout
        self.assertEqual((out.startswith("-A INPUT"), out.endswith("-j ACCEPT\nAWGR\n"), len(out.splitlines())), (True, True, 2))
        put = []

        def native(cmd, **kw):
            if "-restore" in cmd[-1]:
                put.append(cmd[-1])
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return system.run(["printf", r"AWGR_FW iptables\n-P INPUT DROP\n-A INPUT -p tcp --dport 22 -m comment --comment \344\356 -j ACCEPT\n"])
        with mock.patch.object(socksbox, "_nft_host"):
            done = socksbox.fw_sync(1080, {"internet": True, "local": True}, native=native)
        self.assertTrue(put and all("awgr-socks-1080" in x for x in put), done)

    def test_a_program_with_a_long_russian_name(self):
        """Имя программы ядро режет до 15 байт — и посреди буквы: какой это запуск Docker, панель всё равно узнаёт."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        for path, data in (("sys/kernel/random/boot_id", b"B\n"), ("7/comm", "серверный-учёт".encode()[:15] + b"\n"), ("9/comm", b"dockerd\n"),
                           ("9/stat", b"9 (dockerd) S " + b" ".join(b"%d" % i for i in range(4, 30)))):
            os.makedirs(os.path.dirname(f"{d}/{path}"), exist_ok=True)
            with open(f"{d}/{path}", "wb") as f:
                f.write(data)
        self.assertEqual(system._docker_run(d), "B 9:22")


# ================================================================================================ Я6б.13, Я14.10: сеть за клиентом
def cli(ip, nets=(), enabled=True, proto="awg", pk=None):
    return {"public_key": pk or ip, "ip": ip, "enabled": enabled, "proto": proto, **({"nets": tuple(nets)} if nets else {})}


class PlanTest(unittest.TestCase):
    def test_what_is_a_clients_address(self):
        for text, ip, nets in (("10.8.1.6/32", "10.8.1.6", ()), ("10.8.1.6", "10.8.1.6", ()), ("10.8.1.6/32, 192.168.77.0/24", "10.8.1.6", (LAN,)),
                               ("192.168.77.0/24, 10.8.1.6/32", "10.8.1.6", (LAN,)), ("10.8.1.6/32,10.8.1.7/32", "10.8.1.6", ("10.8.1.7/32",)),
                               ("10.8.1.6/24", "10.8.1.0", ("10.8.1.0/24",)), ("fd00::6/128, 10.8.1.6/32, fd00:77::/64", "10.8.1.6", ()),
                               ("fd00::6/128", None, ()), ("", None, ()), ("(none)", None, ()), ("10.8.1.6/32 10.8.1.6/32", "10.8.1.6", ()),
                               ("10.8.1.6/32, 192.168.77.0/24, 192.168.77.5/24", "10.8.1.6", (LAN,))):
            p = awgserver.Peer(KEYS[0], "", text)
            self.assertEqual((p.ip, p.nets), (ip, nets), text)

    def test_nobody_has_one(self):
        self.assertEqual(behind.plan([cli("10.8.1.2"), cli("10.8.1.3")]), [])
        self.assertEqual(behind.plan([]), [])
        b = behind.Behind(None)
        self.assertEqual((b.owner(PC), b.client(PC)), (None, PC))

    def test_the_narrowest_first(self):
        """Как у самого сервера: адрес — того, у кого он записан уже; клиент внутри чужой сети — сам по себе, чей бы он ни был."""
        rows = behind.plan([cli("10.8.1.6", ["192.168.0.0/16"]), cli("10.8.1.7", ["192.168.77.0/24", "10.8.1.0/24"]), cli("10.8.1.8"),
                            cli("192.168.77.9", proto="wg"), cli("10.8.2.2", proto="wg")])
        self.assertEqual(rows, [("10.8.1.6/32", "10.8.1.6", "awg"), ("10.8.1.8/32", "10.8.1.8", "awg"), ("192.168.77.9/32", "192.168.77.9", "wg"),
                                ("10.8.1.0/24", "10.8.1.7", "awg"), (LAN, "10.8.1.7", "awg"), ("192.168.0.0/16", "10.8.1.6", "awg")])
        b = behind.Behind(rows)
        self.assertEqual([b.client(x) for x in (PC, "192.168.77.9", "192.168.5.5", "10.8.1.6", "10.8.1.8", "10.8.1.99", "10.8.2.2", "8.8.8.8", "::1", "")],
                         ["10.8.1.7", "192.168.77.9", "10.8.1.6", "10.8.1.6", "10.8.1.8", "10.8.1.7", "10.8.2.2", "8.8.8.8", "::1", ""])

    def test_one_network_at_two(self):
        """Роутер заменили, а прежний отключён — сеть у нового, в каком бы порядке они ни стояли; оба включены — у последнего, как у awg."""
        a, b = (lambda on=True: cli("10.8.1.6", [LAN], on)), (lambda on=True: cli("10.8.1.7", [LAN], on))
        for clients, ip in (([a(), b()], "10.8.1.7"), ([b(), a()], "10.8.1.6"), ([a(False), b()], "10.8.1.7"), ([a(), b(False)], "10.8.1.6"),
                            ([a(False), b(False)], "10.8.1.7")):
            self.assertEqual(behind.plan(clients), [(LAN, ip, "awg")])
        # отключённый внутри сети включённого: его адресами сейчас ходит тот
        self.assertEqual(behind.plan([cli("10.8.1.6", ["192.168.0.0/16"]), cli("10.8.1.7", [LAN], False)]), [("192.168.0.0/16", "10.8.1.6", "awg")])
        self.assertEqual(behind.plan([cli("10.8.2.2", ["192.168.0.0/16"], proto="wg"), cli("10.8.1.7", [LAN], False)]), [(LAN, "10.8.1.7", "awg"), ("192.168.0.0/16", "10.8.2.2", "wg")])
        # у другого протокола — своя
        self.assertEqual(behind.plan([a(), cli("10.8.2.2", [LAN], proto="wg")]), [(LAN, "10.8.1.6", "awg"), (LAN, "10.8.2.2", "wg")])

    def test_a_disabled_one_is_known_ahead(self):
        """Сеть устройства, которое ждёт правил или его сейчас включат, — уже в правилах: иначе доли секунды она шла бы «По умолчанию»."""
        self.assertEqual(behind.plan([cli("10.8.1.6", [LAN], False)]), [(LAN, "10.8.1.6", "awg")])


R = lambda out, **kw: {"rules": [], "default": out, **kw}  # noqa: E731
DOM = [(["yt"], "up:u1")]


class RulesTest(unittest.TestCase):
    """Правила ядра: сеть за клиентом — его политикой, узкие первыми; нет таких клиентов — текст прежний."""

    def gen(self, iface="awg0", rows=(), cps=None, gp=None, **kw):
        kw.setdefault("groups", [("awg", "iface", "awg0")])
        return nftgen.generate(iface, {}, [{"num": 1, "snat": "10.9.0.2", "mtu": 1300}], gp or R("direct"), cps or {}, behind=rows, **kw)

    @staticmethod
    def chain(text, name="c_prerouting"):
        return [ln.strip() for ln in text.split(f"\tchain {name} {{\n")[1].split("\n\t}")[0].split("\n")]

    @staticmethod
    def policy(text, name):
        return text.split(f"\tchain {name} {{\n")[1].split("\n\t}")[0].strip()

    def test_no_such_clients(self):
        for kw in ({}, {"host_nft": True}, {"sniff_port": 10443, "quic": True}):
            cps = {"10.8.1.6": R("block"), "10.8.1.7": R(1, domain=DOM)}
            self.assertEqual(self.gen(cps=cps, **kw), nftgen.generate("awg0", {}, [{"num": 1, "snat": "10.9.0.2", "mtu": 1300}], R("direct"), cps,
                                                                    groups=[("awg", "iface", "awg0")], **kw))

    def test_the_way_of_the_client(self):
        rows = [("10.8.1.7/32", "10.8.1.8", "awg"), (LAN, "10.8.1.6", "awg"), ("192.168.0.0/16", "10.8.1.9", "awg")]
        for host in (True, False):
            for hold in (False, True):
                text = self.gen(rows=rows, cps={"10.8.1.6": R("block"), "10.8.1.8": R(1)}, host_nft=host, hold=hold)
                got = self.chain(text)
                i = got.index("ip saddr 10.8.1.7/32 goto p_2")
                self.assertEqual(got[i:], ["ip saddr 10.8.1.7/32 goto p_2", f"ip saddr {LAN} goto p_1", "ip saddr 192.168.0.0/16 goto p_global", "goto p_global"])
                self.assertIn("10.8.1.6", "".join(got[:i]) if host else text)                      # сам клиент — раньше
                self.assertEqual((self.policy(text, "p_1"), self.policy(text, "p_2")), ("goto o_block", "goto o_u1"))
                self.check(text)

    def test_direct_gets_its_answers(self):
        """«Напрямую» из частной сети за клиентом — с адресом сервера: его NAT бывает только для подсети VPN. Второй адрес из неё, публичная сеть и
        внутренние сети — как есть; в маршрутизаторе подменяет он сам."""
        rows = [("10.8.1.7/32", "10.8.1.8", "awg"), (LAN, "10.8.1.6", "awg"), ("192.0.2.0/28", "10.8.1.9", "awg"), ("172.16.5.0/24", "10.8.1.9", "awg")]
        for host in (True, False):
            text = self.gen(rows=rows, own_nets=["10.8.1.0/24"], host_nft=host)
            self.assertEqual(self.chain(text, "c_lan_nat")[1:], [f"ip saddr {{ 172.16.5.0/24, {LAN} }} ip daddr != {{ {', '.join(nftgen.LOCAL_NETS)} }} oifname != \"awgr*\" masquerade"])
            self.check(text)
        self.assertNotIn("c_lan_nat", self.gen(rows=rows[:1] + rows[2:3], own_nets=["10.8.1.0/24"]))
        self.assertNotIn("c_lan_nat", self.gen("eth1", rows, link={"subnets": ["10.8.1.0/24"], "net": tr.LAY["subnet"]}))

    def test_by_protocol(self):
        """Два сервера на хосте: сеть — только со своего интерфейса; общая политика протокола — и сети его клиента."""
        rows = [(LAN, "10.8.1.6", "awg"), (LAN, "10.8.2.2", "wg"), ("192.168.0.0/16", "10.8.2.3", "wg")]
        two = {"iface": ["awg0", "awgw0"], "groups": [("awg", "iface", "awg0"), ("wg", "iface", "awgw0")]}
        text = self.gen(rows=rows, cps={"10.8.1.6": R("block"), "10.8.2.2": R(1), "@wg": R("block")}, **two)
        self.assertEqual(self.chain(text)[-5:], [f'iifname "awg0" ip saddr {LAN} goto p_1', f'iifname "awgw0" ip saddr {LAN} goto p_2',
                                                 'iifname "awgw0" ip saddr 192.168.0.0/16 goto p_1', 'iifname "awgw0" goto p_1', "goto p_global"])
        self.check(text)
        # маршрутизатор: интерфейс у всех один — связь
        text = self.gen("eth1", rows, {"10.8.1.6": R("block"), "@wg": R(1)}, groups=[("awg", "net", "10.8.1.0/24"), ("wg", "net", "10.8.2.0/24")],
                        link={"subnets": ["10.8.1.0/24", "10.8.2.0/24"], "net": tr.LAY["subnet"]})
        self.assertEqual(self.chain(text)[-5:-2], [f"ip saddr {LAN} goto p_1", f"ip saddr {LAN} goto p_2", "ip saddr 192.168.0.0/16 goto p_2"])
        self.check(text)

    def test_http3_by_name(self):
        """Очередь QUIC: сеть клиента с правилами по сайтам — в неё, сеть остальных — мимо, и раньше общей политики."""
        rows = [(LAN, "10.8.1.6", "awg"), ("192.168.78.0/24", "10.8.1.7", "awg")]
        for gp, last in ((R("direct"), []), (R("direct", domain=DOM), ["queue num 100 bypass"])):
            text = self.gen(rows=rows, cps={"10.8.1.6": R(1, domain=DOM), "10.8.1.7": R("block")}, gp=gp, sniff_port=10443, quic=True)
            got = self.chain(text, "c_quic")
            i = got.index("ip saddr @q_take queue num 100 bypass") if config.QUIC_QUEUE == 100 else got.index(f"ip saddr @q_take queue num {config.QUIC_QUEUE} bypass")
            last = [f"queue num {config.QUIC_QUEUE} bypass"] if last else []
            self.assertEqual(got[i + 1:], ["ip saddr @q_skip return", f"ip saddr {LAN} queue num {config.QUIC_QUEUE} bypass", "ip saddr 192.168.78.0/24 return", *last])
            self.assertIn("elements = { 10.8.1.6 }", text)
            self.assertIn("elements = { 10.8.1.7 }", text)
        # у протокола своя общая политика, и по сайтам в ней ничего: сеть его клиента с правилами по сайтам — раньше неё
        text = self.gen(["awg0", "awgw0"], [(LAN, "10.8.2.2", "wg")], {"10.8.2.2": R(1, domain=DOM), "@wg": R("block")}, groups=[("awg", "iface", "awg0"), ("wg", "iface", "awgw0")], sniff_port=10443, quic=True)
        got = self.chain(text, "c_quic")
        self.assertEqual(got[got.index("ip saddr @q_skip return") + 1:], [f'iifname "awgw0" ip saddr {LAN} queue num {config.QUIC_QUEUE} bypass', 'iifname "awgw0" return'])

    def check(self, text):
        if os.geteuid() == 0 and shutil.which("nft"):
            r = subprocess.run(["unshare", "-n", "nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr[:600])

    def test_the_whole_internet_behind_a_client(self):
        """«AllowedIPs = 0.0.0.0/0» у клиента сервера (так ошибаются): набор правил встаёт, остальные клиенты — своей дорогой."""
        rows = behind.plan([cli("10.8.1.6"), cli("10.8.1.7", ["0.0.0.0/0"])])
        text = self.gen(rows=rows, cps={"10.8.1.7": R("block")}, host_nft=True)
        self.assertEqual(self.chain(text)[-3:], ["ip saddr 10.8.1.6/32 goto p_global", "ip saddr 0.0.0.0/0 goto p_1", "goto p_global"])
        self.check(text)


class EngineTest(unittest.TestCase):
    """Одна таблица — всем, кто решает по адресу; нет таких клиентов — настройки программ и задания прежние."""

    def setUp(self):
        self.t = f31.FakeT("host")
        self.t.wg = self.t.wg_net = self.t.socks = self.t.socks_net = None
        self.e = f31.engine(self.t)
        self.lan([LAN, "10.8.1.77/32", "203.0.113.0/24"])

    def lan(self, nets, **kw):
        self.e.clients = [cli("10.8.1.2", nets, pk="a", **kw), cli("10.8.1.3", pk="b")]

    def test_once_for_a_list(self):
        rows = self.e.behind_rows()
        self.assertEqual(rows, [("10.8.1.77/32", "10.8.1.2", "awg"), (LAN, "10.8.1.2", "awg"), ("203.0.113.0/24", "10.8.1.2", "awg")])
        self.assertIs(self.e.behind_rows(), rows)
        self.assertEqual(self.e.behind_job(), {"behind": [[n, "10.8.1.2"] for n, _, _ in rows]})
        self.lan([])
        self.assertEqual((self.e.behind_rows(), self.e.behind_job()), ([], {}))
        self.lan([LAN], enabled=True)
        self.e.clients[0]["srv_off"] = True                 # сервер протокола выключен: его клиентов в правилах нет
        self.assertEqual(self.e.behind_rows(), [])
        self.e.clients = []
        self.assertEqual(self.e.behind_rows(), [])

    def test_the_rules_of_the_pass(self):
        st = f31.state([], "direct", clients={"a": {"outbound": "block"}})
        with mock.patch.object(system, "client_ifaces", lambda t: ["awg0"]), mock.patch.object(system, "closed_ifaces", lambda t: []), \
                mock.patch.object(system, "client_groups", lambda t, strict=False: [("awg", "iface", "awg0")]):
            for hold in (False, True):
                text = self.e.build_ruleset(self.t, st, hold=hold)
                self.assertIn(f"\t\tip saddr {LAN} goto p_1\n", text)
                self.assertIn("\tchain p_1 {\n\t\t" + ("" if hold else f"ct label set {config.RULE_DEFAULT_SLOT} ") + "goto o_block\n", text)

    def test_counted_as_the_client(self):
        """Трафик компьютеров — в трафик клиента: и по выходам, и по правилам (их месячный лимит), и у посредника."""
        pk = self.e.pk_by_ip()
        self.assertEqual([pk.get(x) for x in ("10.8.1.2", PC, "10.8.1.77", "10.8.1.3", "192.168.78.1")], ["a", "a", "a", "b", None])
        self.assertEqual(dict(pk), {"10.8.1.2": "a", "10.8.1.3": "b"})
        st = f31.state([], "direct", clients={"a": {"rules_mode": "custom", "rules": [{"id": "r1", "lists": ["n1"], "outbound": "block", "enabled": True}]}})
        with mock.patch.object(self.e, "store", mock.Mock(snapshot=lambda: st), create=True):
            of = self.e.rule_keys(st)
            self.assertEqual((of(PC, 0), of("10.8.1.2", 0), of("192.168.78.1", 0)), (("r1", None), ("r1", None), None))
            seen = []
            self.e.traffic = mock.Mock(update_sni=lambda pid, vals, valid, pk_of, **kw: seen.append(pk_of.get(PC)))
            self.e.led_ = None
            path = os.path.join(tempfile.mkdtemp(), "s")
            with open(path, "w") as f:
                json.dump({"pid": 5, "bytes": {}}, f)
            with mock.patch("app.engine.sni.SNI_STATS", path):
                self.e._sni_account()
        self.assertEqual(seen, ["a"])

    def test_traffic_tables(self):
        """Таблицы учёта прохода: выход и правило — на счёт клиента."""
        self.e.traffic = traffic.Traffic()
        self.e.traffic.data = {"a": traffic._rec()}
        self.t.wg_net = None
        counters = {(PC, "awgr1"): [5, 7], ("10.8.1.2", "awgr1"): [1, 1], ("192.168.78.1", "awgr1"): [100, 100]}
        rules = {(PC, 0): [5, 7], ("10.8.1.2", 0): [1, 1], ("192.168.78.1", 0): [100, 100]}
        st = f31.state([f31.up()], "direct", clients={"a": {"rules_mode": "custom", "rules": [{"id": "r1", "lists": ["n1"], "outbound": "up:u1", "enabled": True}]}})
        self.t.ns = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "{}", "")
        self.e._racct_slots, self.e._lost = (self.t.key, ("awg0",), tuple(self.e.rule_slots(st)), False), {"outs": {}, "rules": {}}
        self.e._own_traffic = lambda: ()
        with mock.patch.object(nftgen, "parse_acct", return_value=counters), mock.patch.object(nftgen, "parse_racct", return_value=rules), \
                mock.patch.object(system, "client_ifaces", lambda t: ["awg0"]):
            self.e.traffic.acct_synced = self.e.traffic.racct_synced = True
            self.e._account(self.t, st)
            self.e._account_rules(self.t, st)
        c = self.e.traffic.data["a"]
        self.assertEqual([*c["by_out"].values()], [{"u1": [6, 8]}])
        self.assertEqual([*c["by_rule"].values()], [{"r1": [6, 8]}])

    def test_jobs_name_the_networks(self):
        """Обрыв соединений после смены выхода, упавшего выхода и у выхода SOCKS5 — и у соединений из этих сетей."""
        jobs = []
        self.t.ns = lambda cmd, input=None, **kw: jobs.append(json.loads(input)) or mock.Mock(returncode=0, stdout='{"seen": 0, "deleted": 0}', stderr="")  # noqa: A002
        e, job = self.e, self.e.behind_job()
        old, new = f31.state([f31.up()], "direct"), f31.state([f31.up()], "up:u1")
        e._drop_upto = None
        with mock.patch.object(config, "DRY_RUN", False), mock.patch.object(e, "trigger", create=True):
            self.assertTrue(e.note_change(old, new))
            with mock.patch.object(e, "_cut_sox"), mock.patch.object(e, "_cut_socks"):
                e._run_drops(self.t, new)
            e._sox_stray(self.t, {"10.8.1.2"})
            with mock.patch.object(e, "_sox_left", return_value={"u1"}), mock.patch.object(e, "_cut_sox"), \
                    mock.patch.object(e, "sox_runs", return_value={"u1": mock.Mock(num=1)}):
                e._sox_drops(self.t, new)
            e._road_was = ({("u1", "awg"): "=1"}, {})
            with mock.patch.object(e, "_roads_now", return_value=({("u1", "awg"): "=2"}, {})), mock.patch.object(e, "_client_roads", return_value={"rules": [], "default": "=2"}), \
                    mock.patch.object(e, "_handler_drops"):
                e._road_drops(self.t, new)
        self.assertEqual([sorted(j.keys() & {"clients", "stray", "marks", "ways"})[0] for j in jobs], ["clients", "marks", "marks", "ways"])
        for j in jobs:
            self.assertEqual(j["behind"], job["behind"])

    def test_the_road_back_from_a_socks_exit(self):
        """К сети за клиентом — по основной таблице (иначе обратная проверка отбросила бы всё, что она шлёт в выход SOCKS5); к адресам
        интернета, записанным клиенту, — нет: правило увело бы мимо выходов чужие соединения."""
        self.assertEqual(self.e._near_nets(self.t), ["10.8.1.0/24", LAN])
        self.lan(["0.0.0.0/0", "10.8.1.0/25", "10.0.0.0/8"])
        self.assertEqual(self.e._near_nets(self.t), ["10.0.0.0/8", "10.8.1.0/24"])
        self.lan([])
        self.assertEqual(self.e._near_nets(self.t), ["10.8.1.0/24"])

    def test_left_records_of_dns(self):
        """«Подсети клиентов» для записей conntrack, которые панель убирает, когда уходит или меняется DNS, — и эти сети."""
        with mock.patch.object(system, "_client_net", return_value="10.8.1.0/24"), mock.patch.object(system, "server_of", lambda t, p="awg": t):
            self.assertEqual(self.e._nets_of_clients(self.t), ["10.8.1.0/24", "10.8.1.77/32", LAN, "203.0.113.0/24"])

    def test_speed_plan(self):
        st = {"settings": {}, "limits": {"a": {"rate_down": 5}}, "upstreams": []}
        with mock.patch.object(system, "client_groups", lambda t, strict=False: [("awg", "iface", "awg0")]):
            text = "\n".join(self.e.shaping_plan(self.t, st)["roots"]["awg0"])
        self.assertIn(f"prio 15 u32 match ip dst {LAN} flowid 7a77:100", text)
        # сеть клиента другого сервера — в его очередях, не в этих
        self.e.clients = [*self.e.clients, cli("10.8.2.2", ["192.168.90.0/24"], proto="wg", pk="w")]
        with mock.patch.object(system, "client_groups", lambda t, strict=False: [("awg", "iface", "awg0"), ("wg", "iface", "awgw0")]):
            st["limits"]["w"] = {"rate_down": 5}
            roots = {dev: "\n".join(x) for dev, x in self.e.shaping_plan(self.t, st)["roots"].items()}
        self.assertEqual({d: ("192.168.90.0/24" in x, LAN in x) for d, x in roots.items()}, {"awg0": (False, True), "awgw0": (True, False)})

    def test_dns_knows_them(self):
        """DNS на сервере получает таблицу с настройками; таких клиентов нет — и поля нет."""
        got = []
        with mock.patch.multiple(self.e, dns_plan=lambda *a: {"listen": ["10.8.1.1"], "addrs": {}, "nets": ["10.8.1.0/24"]}, dns_domains=lambda st: {"lists": {}, "policies": {}},
                                 dns_routes=lambda st: ({}, {}), dns_nets=lambda *a: None, dns_servers=lambda st: [], dns_selfs=lambda *a: [], dns_shown=lambda *a: [],
                                 _run_dns=lambda t, cfg, mt, state: got.append(cfg.get("behind"))), mock.patch.object(config, "DRY_RUN", False):
            st = f31.state([], "direct")
            st["settings"]["panel_dns"] = True
            self.e._sync_dns(self.t, st)
            job = self.e.behind_job()["behind"]
            self.lan([])
            self.e._sync_dns(self.t, st)
        self.assertEqual(got, [job, None])


class ProgramsTest(unittest.TestCase):
    """Посредник и DNS на сервере: компьютер за роутером-клиентом — это сам клиент. Настройки — через файл, как у людей."""
    CFG = {"clients": "10.8.1.0/24", "client_nets": ["10.8.1.0/24"], "behind": [[LAN, "10.8.1.6"]]}

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)

    def write(self, name="c.json", **cfg):
        path = os.path.join(self.dir, name)
        with open(path, "w") as f:
            json.dump({**self.CFG, **cfg}, f)
        return path

    def sniffer(self, **cfg):
        lst = os.path.join(self.dir, "yt")
        with open(lst, "w") as f:
            f.write("video.example\n")
        return sniproxy.Sniffer(self.write(lists={"yt": lst}, client_policy={"10.8.1.6": "p_1"}, policies={
            "p_global": {"mark": 1, "rules": [], "acct": {"rules": [], "default": "direct"}},
            "p_1": {"mark": 2, "rules": [{"lists": ["yt"], "to": {"block": True}, "qmark": 9}], "acct": {"rules": [], "default": "u1"}}}, **cfg))

    def talk(self, s, peer):
        """Соединение с адреса peer: что посредник о нём решил."""
        class Sock(socket.socket):
            getpeername = lambda s: (peer, 5000)  # noqa: E731
            getsockopt = lambda s, *a: b"\0\0" + (80).to_bytes(2, "big") + socket.inet_aton("198.51.100.80") + b"\0" * 8  # noqa: E731
        a, b = socket.socketpair()
        a = Sock(fileno=a.detach())
        with b, mock.patch.object(s, "decide_rule", wraps=s.decide_rule) as decide:
            b.sendall(b"GET / HTTP/1.1\r\nHost: video.example\r\n\r\n")
            asyncio.run(asyncio.wait_for(s.client(a), 5))           # с поломкой посредник пошёл бы на сайт, которого нет, и ждал бы минутами
            return [c.args for c in decide.call_args_list]

    def test_handler(self):
        s = self.sniffer()
        self.assertEqual(self.talk(s, PC), [("10.8.1.6", "video.example")])
        self.assertEqual(self.talk(s, "10.8.1.6"), [("10.8.1.6", "video.example")])
        self.assertEqual(self.talk(s, "192.168.78.5"), [])          # не клиент — закрыто, как было
        self.assertEqual(self.talk(self.sniffer(behind=None), PC), [])

    def test_handler_http3_and_new_path(self):
        s = self.sniffer(quic={"queue": 0, "pass": 7, "block": 5})
        s.queue = mock.Mock()
        hello = mock.Mock(**{"hello.return_value": b"x"})
        with mock.patch.object(sniproxy.nfqueue, "udp_of", return_value=(PC, 1, "198.51.100.80", 443, b"")), mock.patch.object(sniproxy.quic, "kind", return_value="initial"), \
                mock.patch.object(sniproxy.quic, "initial_frames", return_value=(b"d", b"")), mock.patch.object(sniproxy.quic, "Assembler", return_value=hello), \
                mock.patch.object(sniproxy, "_client_hello_sni", return_value="video.example"):
            async def go():
                s.on_packet(3, b"", 5, 7)
            asyncio.run(go())
        s.queue.verdict.assert_called_once_with(3, True, 9)
        path = {"rules": [], "drules": [], "default": "x"}
        self.assertEqual(len(s.qdone), 1)
        s.drop_one({"clients": {"10.8.1.7": {"old": path, "new": path}}}, ({}, {}))
        self.assertEqual(len(s.qdone), 1)
        s.drop_one({"clients": {"10.8.1.6": {"old": path, "new": path}}}, ({}, {}))
        self.assertEqual(s.qdone, {})                               # решение ещё не в ядре — заново новым путём

    def proxy(self, **cfg):
        p = dnsproxy.Proxy(self.write(upstreams=["192.0.2.53"], default={"mark": 1}, routes={"10.8.1.6": None}, **cfg))
        p.load()
        return p

    def test_dns(self):
        p = self.proxy()
        self.assertEqual([p.client(x) for x in (PC, "10.8.1.6", "10.8.1.7", "192.168.78.5", "x")], ["10.8.1.6", "10.8.1.6", "10.8.1.7", None, None])
        asked = []

        async def resolve(query, q, ip):
            asked.append(ip)
            return b"r"
        p.resolve = resolve
        m = b"\0\1\1\0\0\1\0\0\0\0\0\0\1a\0\0\1\0\1"
        srv = dnsproxy.UDPServer(p)
        srv.transport = mock.Mock(is_closing=lambda: False)

        async def go():
            for ip in (PC, "192.168.78.5", "10.8.1.7"):
                srv.datagram_received(m, (ip, 5))
            await asyncio.sleep(0.05)
            for ip in (PC, "192.168.78.5", PC):
                r = asyncio.StreamReader()
                r.feed_data(len(m).to_bytes(2, "big") + m)
                r.feed_eof()
                w = mock.Mock(get_extra_info=lambda _, ip=ip: (ip, 5), drain=mock.AsyncMock())
                await p.handle_tcp(r, w)
                p.tcp_conns["10.8.1.6"] = dnsproxy.CLIENT_TCP_MAX       # у самого роутера соединений — предел: и у компьютера он тот же
        asyncio.run(go())
        self.assertEqual(asked, ["10.8.1.6", "10.8.1.7", "10.8.1.6"])
        self.assertEqual([c.args[1][0] for c in srv.transport.sendto.call_args_list], [PC, "10.8.1.7"])         # ответ — тому, кто спросил
        self.assertEqual(p.tcp_conns, {"10.8.1.6": dnsproxy.CLIENT_TCP_MAX})

    def test_dns_reload_stays_light(self):
        """Сеть за клиентом вписали или его сервер выключили — кэш, пути и соединения программы целы: они не о том, кто спрашивает."""
        a = {**self.CFG, "default": {"mark": 1}}
        self.assertTrue(dnsproxy.listen_only(a, {**a, "behind": []}))
        self.assertTrue(dnsproxy.listen_only({k: v for k, v in a.items() if k != "behind"}, a))
        self.assertFalse(dnsproxy.listen_only(a, {**a, "behind": [], "default": {"mark": 2}}))

    def test_exit_program(self):
        """Программа выходов SOCKS5: соединения компьютеров — среди соединений клиента."""
        p = socksout.Program.__new__(socksout.Program)
        s = [types.SimpleNamespace(client=x, site="1.1.1.1", sport=443, link=None) for x in (PC, "10.8.1.6", "192.168.78.5")]
        p.exits = {"u1": types.SimpleNamespace(sessions=s)}
        p.udp = types.SimpleNamespace(flows={x: types.SimpleNamespace(src=(x, 1), conns={}, ex=types.SimpleNamespace(uid="u1")) for x in (PC, "10.8.1.7")})
        p.udp.flows[PC].conns = {socksout.key_of("8.8.8.8", 53): 1}
        self.assertEqual({r[0] for r in p.conns(["10.8.1.6"], [[LAN, "10.8.1.6"]])}, {PC, "10.8.1.6"})
        self.assertIn([PC, "8.8.8.8", "u1", socket.IPPROTO_UDP, 53], p.conns(["10.8.1.6"], [[LAN, "10.8.1.6"]]))
        self.assertEqual({r[0] for r in p.conns(["10.8.1.6"])}, {"10.8.1.6"})


def rec(src, dst="198.51.100.80", proto=6, dport=443, mark=0, rdst=None, rsrc=None):
    return {"src": src, "dst": dst, "proto": proto, "dport": dport, "mark": mark, "rdst": rdst or src, "rsrc": rsrc or dst, "sport": 1}


class RecordsTest(unittest.TestCase):
    """ctflush.py: записи соединений из сетей за клиентами — их."""

    def go(self, job, rows):
        out = []

        def dump(s, want=None, to=None):
            self.want = want
            return [dict(r) for r in rows if r["src"] in want]
        with mock.patch.object(ctflush, "dump", dump), mock.patch.object(ctflush, "delete", lambda s, todo: out.extend(todo) or len(todo)), \
                mock.patch.object(sys, "stdin", mock.Mock(read=lambda: json.dumps(job))), mock.patch("socket.socket"), mock.patch("builtins.print") as said:
            ctflush.main()
        return [r["src"] for r in out], json.loads(said.call_args.args[0])["seen"]

    ROWS = [rec(PC), rec("10.8.1.6"), rec("10.8.1.7"), rec("192.168.78.5")]
    LANS = {"behind": [[LAN, "10.8.1.6"]]}

    def test_a_new_path(self):
        way = {"old": {"rules": [], "default": "direct"}, "new": {"rules": [], "default": "up:u1"}}
        job = {"clients": {"10.8.1.6": way}, "lists": {}, "skip": []}
        self.assertEqual(self.go({**job, **self.LANS}, self.ROWS), ([PC, "10.8.1.6"], 2))
        self.assertEqual(self.go(job, self.ROWS), (["10.8.1.6"], 1))
        self.assertIsInstance(self.want, frozenset)             # сетей нет — прежний отбор, без лишней работы на сотнях тысяч чужих записей
        self.assertEqual(self.go({"marks": [0x2001], "who": ["10.8.1.6"], **self.LANS}, [rec(PC, mark=0x2001), rec(PC, mark=0x2002)]), ([PC], 2))
        quic = rec(PC, proto=17, mark=ctflush.QUIC_CT_BIT | 5)
        self.assertEqual(self.go({"quic": ["10.8.1.6"], **self.LANS}, [quic, rec(PC, proto=17)]), ([PC], 2))

    def test_the_exit_went_down(self):
        job = {"ways": {"pols": [{"rules": [], "default": "direct"}], "who": {"10.8.1.6": 0}, "live": {}, "marks": [0x2001], "tunnels": ["10.9.0.2"]}, "skip": []}
        rows = [rec(PC, rdst="10.9.0.2"), rec(PC, rdst="203.0.113.9"), rec("10.8.1.6", rdst="10.9.0.2")]
        self.assertEqual(self.go({**job, **self.LANS}, rows), ([PC, "10.8.1.6"], 3))

    def test_udp_left_by_the_exit_program(self):
        self.assertEqual(self.go({"stray": ["10.8.1.6"], "marks": [], "skip": [], **self.LANS}, [rec(PC, proto=17), rec("192.168.78.5", proto=17)]), ([PC], 1))

    def test_as_a_program_of_its_own(self):
        """Файлом, как его зовёт панель: пакета app нет, behind.py — рядом."""
        r = subprocess.run([sys.executable, os.path.join(ROOT, "app", "ctflush.py")], input=json.dumps({"stray": ["10.8.1.6"], **self.LANS}),
                           capture_output=True, text=True, cwd="/")
        self.assertNotIn("Import", r.stderr)
        self.assertNotIn("ModuleNotFound", r.stderr)


class SpeedTest(unittest.TestCase):
    """Предел скорости клиента — и на сеть за ним: тот же класс."""

    def tree(self, clients, lan, total=None, **kw):
        p = shaping.plan_groups([{"dev": "awg0", "ifb": "awgq0", "no": 0, "net": None, "total": total, "clients": clients, "lan": lan, **kw}], [])
        return p["roots"]

    def lans(self, cmds):
        return [ln.split("u32 match ip ")[1] for ln in cmds if " prio 15 " in ln]

    def test_the_same_class(self):
        lan = [("10.8.1.6/32", "10.8.1.6"), ("10.8.1.9/32", "10.8.1.9"), (LAN, "10.8.1.6"), ("192.168.0.0/16", "10.8.1.7")]
        got = self.tree({"10.8.1.6": {"down": 5, "up": 5}, "10.8.1.7": {"down": 9}, "10.8.1.9": {}}, lan)
        self.assertEqual(self.lans(got["awg0"]), ["dst 10.8.1.9/32 flowid 7a77:2", f"dst {LAN} flowid 7a77:100", "dst 192.168.0.0/16 flowid 7a77:101"])
        self.assertEqual(self.lans(got["awgq0"]), ["src 10.8.1.9/32 flowid 7a77:2", f"src {LAN} flowid 7a77:100", "src 192.168.0.0/16 flowid 7a77:2"])

    def test_nothing_to_limit(self):
        clients = {"10.8.1.6": {}, "10.8.1.7": {"down": 5}}
        self.assertEqual(self.tree(clients, [(LAN, "10.8.1.6")]), self.tree(clients, []))        # предел — не у него
        self.assertEqual(self.tree({"10.8.1.6": {}}, [(LAN, "10.8.1.6")]), {})
        self.assertEqual(self.lans(self.tree(clients, [(LAN, "10.8.1.6")], {"down": 100})["awg0"]), [f"dst {LAN} flowid 7a77:100"])

    def test_in_the_router(self):
        """Связь маршрутизатора: второй адрес клиента — в ветке его протокола."""
        lan = [("10.8.1.77/32", "10.8.1.6")]
        got = self.tree({"10.8.1.6": {"down": 5}}, lan, net="10.8.1.0/24")["awg0"]
        self.assertEqual(self.lans(got), ["dst 10.8.1.77/32 flowid 7a77:100"])
        self.assertLess(next(i for i, x in enumerate(got) if " prio 15 " in x), next(i for i, x in enumerate(got) if " prio 20 " in x))


    def test_the_whole_tree(self):
        """Очереди целиком, на хосте и в маршрутизаторе: пропавшая строка — предел не у того или интернета нет у всех."""
        lan = [(LAN, "10.8.1.6")]
        q = lambda rate, ceil: "rate {} ceil {} burst {b} cburst {b} quantum {}".format(f"{rate}kbit", f"{ceil}kbit", max(1514, min(rate * 125 // 10, 60000)),  # noqa: E731
                                                                                       b=max(ceil * 125 // 100, 65536))
        hashed = lambda dev, off: [f"filter add dev {dev} parent 7a77: protocol ip prio 10 {x}" for x in  # noqa: E731
                                   ("u32", "handle 2: u32 divisor 256", f"u32 ht 800:: match u32 0 0 hashkey mask 0x000000ff at {off} link 2:")]
        one = lambda dev, key, ip, last, minor: f"filter add dev {dev} parent 7a77: protocol ip prio 10 u32 ht 2:{last}: match ip {key} {ip}/32 flowid 7a77:{minor}"  # noqa: E731
        got = self.tree({"10.8.1.6": {"down": 5}, "10.8.1.17": {}}, lan, {"down": 90, "up": 90})
        self.assertEqual(got["awg0"], [
            "qdisc add dev awg0 root handle 7a77: htb default 2", "class add dev awg0 parent 7a77: classid 7a77:1 htb " + q(90000, 90000),
            "class add dev awg0 parent 7a77:1 classid 7a77:2 htb " + q(30000, 90000), "qdisc add dev awg0 parent 7a77:2 fq_codel", *hashed("awg0", 16),
            "class add dev awg0 parent 7a77:1 classid 7a77:100 htb " + q(5000, 5000), "qdisc add dev awg0 parent 7a77:100 fq_codel", one("awg0", "dst", "10.8.1.6", "6", "100"),
            "class add dev awg0 parent 7a77:1 classid 7a77:101 htb " + q(30000, 90000), "qdisc add dev awg0 parent 7a77:101 fq_codel", one("awg0", "dst", "10.8.1.17", "11", "101"),
            f"filter add dev awg0 parent 7a77: protocol ip prio 15 u32 match ip dst {LAN} flowid 7a77:100"])
        self.assertEqual(got["awgq0"][4:7], hashed("awgq0", 12))
        got = self.tree({"10.8.1.6": {"up": 5}, "10.8.1.17": {}}, lan, {"up": 90}, net="10.8.1.0/24")
        self.assertEqual(list(got), ["awgq0"])
        self.assertEqual(got["awgq0"], [
            "qdisc add dev awgq0 root handle 7a77: htb default 2", "class add dev awgq0 parent 7a77: classid 7a77:2 htb " + q(100_000_000, 100_000_000), "qdisc add dev awgq0 parent 7a77:2 fq_codel",
            "class add dev awgq0 parent 7a77: classid 7a77:10 htb " + q(90000, 90000), "class add dev awgq0 parent 7a77:10 classid 7a77:20 htb " + q(30000, 90000), "qdisc add dev awgq0 parent 7a77:20 fq_codel",
            "class add dev awgq0 parent 7a77:10 classid 7a77:100 htb " + q(5000, 5000), "qdisc add dev awgq0 parent 7a77:100 fq_codel",
            "class add dev awgq0 parent 7a77:10 classid 7a77:101 htb " + q(30000, 90000), "qdisc add dev awgq0 parent 7a77:101 fq_codel",
            *hashed("awgq0", 12), one("awgq0", "src", "10.8.1.6", "6", "100"), one("awgq0", "src", "10.8.1.17", "11", "101"),
            f"filter add dev awgq0 parent 7a77: protocol ip prio 15 u32 match ip src {LAN} flowid 7a77:100",
            "filter add dev awgq0 parent 7a77: protocol ip prio 20 u32 match ip src 10.8.1.0/24 flowid 7a77:20"])


class ExitProgramTest(unittest.TestCase):
    """Обрыв в программе выходов SOCKS5 (engine/sox.py): что спросили, что оборвали и что осталось следующему проходу."""

    def setUp(self):
        self.t = f31.FakeT("host")
        self.e = f31.engine(self.t)
        self.e.clients = [cli("10.8.1.2", [LAN], pk="a"), cli("10.8.1.3", pk="b")]
        self.e.sox, self.asked, self.stray = object(), [], []
        self.e._sox_stray = lambda t, who: self.stray.append(set(who))
        self.rows = [[PC, f31.SITE, "u1", socket.IPPROTO_TCP, 443], ["10.8.1.2", f31.SITE, "u1", socket.IPPROTO_UDP, 443]]
        self.mute = ()
        self.e.sox_ask = self.ask
        p = mock.patch.object(config, "DRY_RUN", False)
        p.start()
        self.addCleanup(p.stop)

    def ask(self, req):
        self.asked.append(req)
        if req["op"] in self.mute:
            return None
        return {"conns": self.rows} if req["op"] == "conns" else {"cut": len(req.get("conns") or ()), "udp": 1}

    def job(self, **kw):
        way = {"old": {"rules": [], "default": "up:u1"}, "new": {"rules": [], "default": "direct"}}
        return {"clients": {"10.8.1.2": way}, "lists": {}, "skip": [], "quic": [], **kw}

    def test_cut_in_the_network_too(self):
        self.assertTrue(self.e._cut_sox(self.t, self.job(), ()))
        self.assertEqual(self.asked[0], {"op": "conns", "clients": ["10.8.1.2"], "behind": [[LAN, "10.8.1.2"]]})
        self.assertEqual(self.asked[1]["conns"], [["10.8.1.2", f31.SITE], [PC, f31.SITE]])
        self.assertEqual(self.stray, [{"10.8.1.2"}])            # чьи записи UDP убирать — адресами клиентов (ctflush, behind)

    def test_names_changed(self):
        """Сменились правила по сайтам: открытый QUIC через выход SOCKS5 — тоже заново."""
        way = {"rules": [], "default": "up:u1"}
        self.rows = [[PC, f31.SITE, "u1", socket.IPPROTO_UDP, 443], [PC, f31.SITE2, "u1", socket.IPPROTO_UDP, 53], [PC, f31.SITE2, "u1", socket.IPPROTO_TCP, 443]]
        self.assertTrue(self.e._cut_sox(self.t, {"clients": {"10.8.1.2": {"old": way, "new": way}}, "lists": {}, "skip": [], "quic": ["10.8.1.2"]}, ()))
        self.assertEqual(self.asked[1]["conns"], [[PC, f31.SITE]])

    def test_no_answer(self):
        """Программа не ответила — всё то же следующему проходу: и выходы целиком, и смены пути, сколько бы их ни ждало."""
        for mute in (("cut",), ("conns", "cut")):
            self.mute, self.e._sox_jobs, self.e._sox_todo = mute, [], None
            self.e.__dict__.pop("_sox_todo")
            self.assertFalse(self.e._cut_sox(self.t, self.job(), {"u1"}))
            self.assertEqual((self.e._sox_todo["exits"], self.e._sox_jobs), ({"u1"}, [self.job()]))
        two = [self.job(n=1), self.job(n=2), self.job(n=3)]
        self.e._sox_jobs, self.e._sox_todo = list(two), {**self.e._sox_todo, "exits": set()}
        with mock.patch.object(self.e, "_sox_left", return_value=set()):
            self.e._sox_drops(self.t, {})
            self.assertEqual(sorted(j["n"] for j in self.e._sox_jobs), [1, 2, 3])
            self.mute = ()
            self.e._sox_drops(self.t, {})
        self.assertEqual(self.e._sox_jobs, [])

    def test_exits_gone(self):
        self.assertTrue(self.e._cut_sox(self.t, {}, {"u1"}))
        self.assertEqual((self.asked, self.stray), ([{"op": "cut", "exits": ["u1"], "conns": []}], [{"10.8.1.2", "10.8.1.3"}]))


class StateTest(s32c.Server):
    def test_rows_of_the_list(self):
        """Список клиентов движка знает сети, а страница панели их не получает: показывать там нечего."""
        pk = self.add("Office")["public_key"]
        srv = self.e.srv
        sc, rows = srv.load(self.e.target)
        sc.peer(pk).allowed_ips += f", {LAN}"
        srv._write(self.e.target, sc, rows)
        self.e.clients = srv.list_clients(self.e.target)
        self.assertEqual({c["public_key"]: c.get("nets") for c in self.e.clients if c.get("nets")}, {pk: (LAN,)})
        from app.api import state
        row = next(c for c in state._state_view()["clients"] if c["public_key"] == pk)
        self.assertNotIn("nets", row)
        self.assertEqual(len(protos.PROTOS), 3)


# ================================================================================================ настоящее ядро
def real_case():
    class Lan(g31.real_case()):
        """Клиент — роутер: его сеть 192.168.77.0/24 приходит на сервер без подмены адреса. Проход, программы и правила — настоящие."""

        def setUp(self):
            super().setUp()
            self.e.clients = [cli(f31.CLIENT, [LAN], pk="a"), cli("10.8.1.9", pk="b")]
            sox_net.route(LAN, dev="awg0")
            self.cli.run(lambda: sox_net.addr("lo", PC + "/32"))

        def pc(self, ip=f31.SITE, port=443, udp=False, timeout=1.5):
            """Соединение с компьютера за роутером."""
            def go():
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
                self.stack.callback(s.close)
                s.settimeout(timeout)
                s.bind((PC, 0))
                s.connect((ip, port))
                return s
            return self.cli.run(go)

        def mine(self, default="direct", mine="up:u1", **kw):
            st = self.st(default, **kw)
            st["clients"] = {"a": {"outbound": mine}}
            return st

        def test_the_exit_of_the_client(self):
            """Свой выход роутера — и у компьютера: TCP, UDP и сайты правила; мимо — ничего. Сменили выход — его соединения обрываются."""
            old = self.mine()
            self.ready(old)
            a, u, y = self.pc(), self.pc(port=53, udp=True), self.pc()
            self.assertEqual((self.says(a, g31.OTHER), self.says(y, g31.HELLO)), (b"PROXY " + g31.OTHER, b"TWO " + g31.HELLO))
            for _ in range(20):
                self.assertEqual(self.says(u), b"hi")
            new = self.mine(mine="direct")
            self.assertTrue(self.e.note_change(old, new))
            self.step(new)
            self.assertEqual(e31.ending(a), "reset")
            self.assertEqual((self.says(u), self.says(y)), (b"DIRECT hi", b"TWO hi"))
            self.assertEqual(self.says(self.pc(), g31.OTHER), b"DIRECT " + g31.OTHER)

        def test_block(self):
            st = self.mine(mine="block", to="direct")
            st["clients"]["a"].update(rules_mode="custom", rules=[])
            self.ready(st)
            for udp in (False, True):
                with self.assertRaises(OSError):
                    s = self.pc(port=53 if udp else 443, udp=udp, timeout=1)
                    self.says(s)
                    self.says(s)
            with self.assertRaises(OSError):
                self.pc(f31.SITE2, timeout=1)

        def test_sites_open_with_domain_rules(self):
            """Общее правило по сайту, у роутера ничего своего: сайты с компьютера открываются — и из правила, и остальные (Я14.10)."""
            self.ready(self.st("direct"))
            self.assertEqual(self.says(self.pc(), g31.HELLO), b"TWO " + g31.HELLO)
            self.assertEqual(self.says(self.pc(), g31.OTHER), b"DIRECT " + g31.OTHER)
            time.sleep(1.2)
            self.e.sni.proc.terminate()
            self.e.sni.proc.wait(5)
            with open(sys.modules["app.engine.sni"].SNI_STATS) as f:
                self.assertEqual({k.split("|")[0] for k in json.load(f)["bytes"]}, {f31.CLIENT})
    return Lan


if INNER:
    Lan = real_case()


@unittest.skipUnless(os.geteuid() == 0 and not INNER and shutil.which("nft") and shutil.which("nsenter"), "нужны root, nft и своя сеть")
class LanRoadTest(unittest.TestCase):
    """Каждая проверка Lan — в своей сети и своём процессе."""


for _n in ("test_the_exit_of_the_client", "test_block", "test_sites_open_with_domain_rules"):
    setattr(LanRoadTest, _n, f31._in_a_network_of_its_own("Lan", _n, "tests.test_v127_ya3d", "AWGR_YA3D_INNER"))


if __name__ == "__main__":
    unittest.main()

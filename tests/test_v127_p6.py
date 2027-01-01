"""1.27.0, этап 2.3, часть 6б: Н5 — «хост → контейнер» переносит нынешний сервер хоста (ответ владельца 2026-12-09 «В»).

Стенд части 6а (тестовый VPS): после «контейнер → хост → контейнер» свой контейнер поднимался с файлами awg-server/data,
оставшимися до перехода на хост, — сервер того дня: на хосте порт 27913, в контейнере — 21892, удалённый на хосте клиент
подключался снова. Теперь установщик переносит сервер хоста в свой контейнер (move_host, обратная сторона move_server): те же
ключи, порт, маскировка и клиенты; прежние файлы — в сторону; служба хоста — первой; не поднялся — всё обратно; обрыв —
следующий запуск установщика доводит или возвращает. Каждая защита — тестом, который краснеет при её поломке (проверено
ломкой: скрипт вне репозитория)."""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from app import awgserver, movehost, system  # noqa: E402
from test_v127_p5 import CONF, KEY, SH, Shell, at, between, block, sh_fn  # noqa: E402

DISABLED = f"\n#awgr:disabled\n#[Peer]\n#PublicKey = {'C' * 43}=\n#AllowedIPs = 10.8.1.3/32\n"
HOST_CONF = (CONF.replace("Address = 10.8.1.0/24", "Address = 10.8.1.1/24")
             .replace("Jc = 4\n", "Jc = 4\nPostUp = iptables -t nat -A POSTROUTING -s 10.8.1.0/24 -j MASQUERADE\n"
                                  "PostDown = iptables -t nat -D POSTROUTING -s 10.8.1.0/24 -j MASQUERADE\n"
                                  "SaveConfig = true\n") + DISABLED)


class _HostBase(Shell):
    """Сервер на хосте (HOSTCONF — tmp/etc/awg0.conf), прежние файлы своего контейнера в awg-server/data, .env режима
    контейнера (вопрос уже задан), поддельный ss — порт свободен или занят."""

    def setUp(self):
        super().setUp()
        self.etc = os.path.join(self.tmp, "etc")
        os.makedirs(self.etc)
        with open(os.path.join(self.etc, "awg0.conf"), "w") as f:
            f.write(HOST_CONF)
        with open(os.path.join(self.etc, "clientsTable"), "w") as f:
            f.write("[]")
        os.makedirs(self.srv)
        with open(os.path.join(self.srv, "awg0.conf"), "w") as f:
            f.write("[Interface]\nListenPort = 21892\n")                 # сервер дня перехода на хост
        self.env_file = os.path.join(self.tmp, ".env")
        with open(self.env_file, "w") as f:
            f.write("PANEL_PORT=1\nAWG_MODE=container\n")
        with open(os.path.join(self.bin, "ss"), "w") as f:
            f.write('#!/bin/bash\n[ -n "${SS_BUSY:-}" ] && echo "udp UNCONN 0 0 0.0.0.0:$SS_BUSY 0.0.0.0:*"\n'
                    '[ -n "${SS_TCP:-}" ] && echo "tcp LISTEN 0 511 0.0.0.0:$SS_TCP 0.0.0.0:*"\nexit 0\n')
        self.mark = os.path.join(self.data, "host-move")

    def off_record(self, **extra):
        with open(os.path.join(self.data, "awg-off.json"), "w") as f:
            json.dump({"mode": "host", "unit": "awg-quick@awg0", **extra}, f)

    def record(self):
        with open(os.path.join(self.data, "awg-off.json")) as f:
            return json.load(f)

    def env_mode(self):
        with open(self.env_file) as f:
            return re.search(r"^AWG_MODE=(.*)$", f.read(), re.M).group(1)

    def aside(self, suffix):
        return [n for n in os.listdir(self.tmp) if re.match(rf"(etc|data)\.{suffix}-\d{{8}}-\d{{6}}$", n)] + \
               [n for n in os.listdir(os.path.dirname(self.srv)) if re.match(rf"data\.{suffix}-\d{{8}}-\d{{6}}$", n)]

    def vars(self):
        return (f'ENV_FILE="{self.env_file}"; HOST_MOVE_MARK="{self.mark}"; MODE_FROM="{self.mode_from}"; '
                'HOST_MOVED=0\n')

    @property
    def mode_from(self):
        return os.path.join(self.data, "mode-from")


MOVE = (sh_fn("host_server_files") + sh_fn("host_server_aside") + sh_fn("host_unit_off") + sh_fn("hooks_note") + sh_fn("own_log") + sh_fn("move_host") + sh_fn("run_server_container") + sh_fn("router_up") + sh_fn("dns_nets_of")
        + sh_fn("link_mine") + sh_fn("has_1270") + sh_fn("awg_off_mode") + sh_fn("awg_off_to_container") + sh_fn("router_made_go")
        + sh_fn("port_busy") + sh_fn("udp_busy") + 'link_input_ip() { echo 10.255.255.243; }\n')


# ============================================================ перенос
class MoveHostTest(_HostBase):
    def move(self, **env):
        return self.run_sh(self.vars() + 'AMN=""; AMN_STOPPED=""; AWG_MODE=container\n' + MOVE
                           + 'move_host; echo "rc=$? AMN=${AMN:-} STOPPED=${AMN_STOPPED:-} MODE=$AWG_MODE"\n', **env)

    def test_moved(self):
        r, ls = self.move()
        self.assertIn("rc=0 AMN=amnezia-awg2 STOPPED= MODE=container", r.stdout, r.stdout + r.stderr)
        c = self.get_state()["amnezia-awg2"]
        self.assertEqual(c["status"], "running")
        self.assertEqual(c["policy"], "always")                             # после точки невозврата
        self.assertEqual(c["mounts"][1], self.srv)                          # свой: папка сервера на диске
        self.assertEqual(c["ports"], {"51820/udp": "51820"})                # порт сервера хоста, не прежнего контейнера
        self.assertFalse(os.path.exists(self.etc))                          # папка хоста отложена, ключи в ней
        moved = self.aside("moved")
        self.assertEqual(len(moved), 1, os.listdir(self.tmp))
        self.assertTrue(os.path.exists(os.path.join(self.tmp, moved[0], "awg0.conf")))
        old = self.aside("old")
        self.assertEqual(len(old), 1)                                       # прежние файлы своего — в сторону
        with open(os.path.join(os.path.dirname(self.srv), old[0], "awg0.conf")) as f:
            self.assertIn("21892", f.read())
        with open(self.mark) as f:                                          # снимает запуск новой панели; в ней — куда папка
            self.assertEqual(f.read().splitlines()[1], os.path.join(self.tmp, moved[0]))
        i = lambda p: at(ls, p)  # noqa: E731
        order = [i(lambda x: x == "docker update --restart always awg-router"),
                 i(lambda x: "compose stop awg-router" in x),
                 i(lambda x: x == "systemctl stop awg-quick@awg0"),
                 i(lambda x: "app.movehost own /move /own" in x),
                 i(lambda x: "app.linkup" in x and "--guard-dir" in x),
                 i(lambda x: x.startswith("docker create")),
                 i(lambda x: x == "docker start amnezia-awg2"),
                 i(lambda x: x == "systemctl disable awg-quick@awg0"),
                 i(lambda x: x == "docker update --restart always amnezia-awg2")]
        self.assertEqual(order, sorted(order), ls)
        create = next(x for x in ls if x.startswith("docker create"))
        self.assertIn("--restart no", create)                               # до конца переноса — «no»
        self.assertIn("app.movehost check /move own", "\n".join(ls))
        self.assertFalse([x for x in ls if "enable" in x and x.startswith("systemctl")], ls)

    def test_not_up_everything_back(self):
        r, ls = self.move(AWG_UP="0")
        self.assertIn("rc=1 AMN= STOPPED= MODE=host", r.stdout)
        self.assertIn("did not come up", r.stdout)
        st = self.get_state()
        self.assertNotIn("amnezia-awg2", st)
        self.assertNotIn("awg-router-net", st)
        with open(os.path.join(self.srv, "awg0.conf")) as f:
            self.assertIn("21892", f.read())                               # прежнее — на месте
        self.assertEqual(self.aside("old"), [])
        self.assertTrue(os.path.exists(os.path.join(self.etc, "awg0.conf")))
        back = at(ls, lambda x: x == "docker rm -f amnezia-awg2")
        self.assertIn("systemctl enable --now awg-quick@awg0", ls[back:])
        self.assertIn("docker rm -f awg-router-net", ls[back:])            # маршрутизатор этого переноса — прочь
        self.assertNotIn("systemctl disable awg-quick@awg0", ls)
        self.assertEqual(self.env_mode(), "host")
        self.assertFalse(os.path.exists(self.mark))

    def test_router_there_before_stays(self):
        self.set_state({"awg-router-net": {"status": "running"}})
        r, ls = self.move(AWG_UP="0")
        self.assertIn("rc=1", r.stdout)
        self.assertNotIn("docker rm -f awg-router-net", ls)

    def test_port_taken_back(self):
        r, ls = self.move(SS_BUSY="51820")
        self.assertIn("rc=1", r.stdout)
        self.assertIn("UDP port 51820 is taken by another program", r.stdout)
        self.assertFalse([x for x in ls if x.startswith("docker create")])
        self.assertIn("systemctl enable --now awg-quick@awg0", ls)
        with open(os.path.join(self.srv, "awg0.conf")) as f:
            self.assertIn("21892", f.read())
        self.assertEqual(self.env_mode(), "host")

    def test_own_files_failed_back(self):
        r, ls = self.move(OWN_RC="1")
        self.assertIn("rc=1", r.stdout)
        self.assertFalse([x for x in ls if x.startswith("docker create")])
        self.assertIn("systemctl enable --now awg-quick@awg0", ls)
        with open(os.path.join(self.srv, "awg0.conf")) as f:
            self.assertIn("21892", f.read())

    def test_check_failed_nothing_changes(self):
        r, ls = self.move(CHECK_RC="1")
        self.assertIn("rc=1 AMN= STOPPED= MODE=host", r.stdout)
        self.assertFalse([x for x in ls if x.startswith("systemctl") or "compose stop" in x], ls)
        self.assertFalse(os.path.exists(self.mark))
        self.assertEqual(self.env_mode(), "host")

    def test_container_name_taken_nothing_changes(self):
        # контейнер с именем своего (чужой — то же имя у приложения AmneziaVPN): не трогать ни его, ни сервер хоста
        self.set_state({"amnezia-awg2": {"status": "exited", "mounts": ["/elsewhere"]}})
        r, ls = self.move()
        self.assertIn("rc=1", r.stdout)
        self.assertIn("A container named amnezia-awg2 is there already", r.stdout)
        self.assertFalse([x for x in ls if x.startswith("systemctl") or "compose stop" in x or "docker rm" in x], ls)
        self.assertIn("amnezia-awg2", self.get_state())
        self.assertEqual(self.env_mode(), "host")

    def test_switched_off_moves_switched_off(self):
        self.off_record(last=HOST_CONF.replace("51820", "40000"))
        r, ls = self.move()
        self.assertIn("rc=0 AMN=amnezia-awg2 STOPPED=off MODE=container", r.stdout, r.stdout + r.stderr)
        self.assertIn("app.movehost own /move /own --off", "\n".join(ls))
        c = self.get_state()["amnezia-awg2"]
        self.assertEqual(c["status"], "created")                            # не запущен
        self.assertEqual(c["policy"], "no")
        self.assertNotIn("docker start amnezia-awg2", ls)
        self.assertNotIn("docker update --restart always amnezia-awg2", ls)
        with open(os.path.join(self.srv, "awgr-guard-awg0.nft")) as f:
            self.assertEqual(f.read(), system.CLOSED_GUARD.format(iface="awg0"))
        rec = self.record()
        self.assertEqual((rec["mode"], rec["name"], rec["own"], rec["policy"]), ("container", "amnezia-awg2", True, "always"))
        self.assertIn("ListenPort = 40000", rec["last"])                    # ждёт включения и здесь (решения Ч, Ч2а6.04)
        self.assertNotIn("PostUp", rec["last"])
        self.assertFalse(os.path.exists(self.etc))

    def test_switched_off_back_stays_off(self):
        self.off_record()
        r, ls = self.move(OWN_RC="1")
        self.assertIn("rc=1", r.stdout)
        self.assertFalse([x for x in ls if x.startswith("systemctl") and ("start" in x or "enable" in x)], ls)
        self.assertEqual(self.record()["mode"], "host")

    def test_runs_after_the_image_before_the_router(self):
        i = SH.index("  move_host || true")
        self.assertLess(SH.index("server_image; fi"), i)
        self.assertLess(SH.index('move_app "$AMN" || true'), i)
        self.assertLess(i, SH.index('_in=(--input "$AMN")'))
        self.assertLess(i, SH.index('if [ "$AWG_MODE" = host ] && has_1270 "$DIR" container; then'))   # неудача — роутер прочь
        for x in re.findall(r"^.*docker compose run.*$", sh_fn("move_host"), re.M):
            self.assertIn("own_session", x)


class MoveAppCheckOwnTest(Shell):
    """Перенос контейнера приложения в свой при сервере на хосте (хост → контейнер, «Move its server …»): проверка переноса
    на хост («сервер на хосте уже есть») отказывала, и контейнер приложения оставался как был."""

    def test_check_for_own(self):
        self.assertIn("app.movehost check /move own", sh_fn("move_app"))


# ============================================================ обрыв: следующий запуск доводит или возвращает
RECOVER = (sh_fn("our_container") + sh_fn("envget") + sh_fn("awg_off_mode") + sh_fn("awg_off_to_container")
           + sh_fn("link_mine") + sh_fn("router_made_go") + sh_fn("host_server_files") + sh_fn("host_server_aside") + sh_fn("host_unit_off") + sh_fn("recover_cut")
           + between("# A move or a switch of the mode cut off midway — put right before", 'AMN_STOPPED=""'))


class RecoverCutTest(_HostBase):
    def recover(self, **env):
        return self.run_sh(self.vars() + RECOVER + 'echo "MOVED=$HOST_MOVED MODE=$AWG_MODE PREV=$PREV_AWG_MODE"\n', **env)

    def cut(self, own=True, status="running", router=True):
        open(self.mark, "w").close()
        st = {"amnezia-awg2": {"status": status, "policy": "no", "mounts": ["/lib/modules", self.srv if own else "/x"]}}
        if router:
            st["awg-router-net"] = {"status": "running"}
        self.set_state(st)

    def test_folder_there_back_to_the_host(self):
        self.cut()
        r, ls = self.recover()
        self.assertIn("MOVED=0 MODE=host PREV=host", r.stdout)
        st = self.get_state()
        self.assertNotIn("amnezia-awg2", st)
        self.assertNotIn("awg-router-net", st)
        self.assertIn("systemctl enable --now awg-quick@awg0", ls)
        self.assertEqual(self.env_mode(), "host")
        self.assertFalse(os.path.exists(self.mark))
        self.assertIn("was cut off: the server on the host is back", r.stdout)

    def test_folder_there_switched_off_stays_off(self):
        self.cut()
        self.off_record()
        r, ls = self.recover()
        self.assertNotIn("systemctl enable --now awg-quick@awg0", ls)
        self.assertNotIn("amnezia-awg2", self.get_state())

    def test_not_ours_is_left(self):
        self.cut(own=False)
        self.recover()
        self.assertIn("amnezia-awg2", self.get_state())

    def test_folder_aside_finished(self):
        shutil.rmtree(self.etc)
        self.cut(status="exited")
        r, ls = self.recover()
        self.assertIn("MOVED=1 MODE=container PREV=host", r.stdout)
        c = self.get_state()["amnezia-awg2"]
        self.assertEqual((c["status"], c["policy"]), ("running", "always"))
        self.assertTrue(os.path.exists(self.mark))                          # снимет запуск новой панели
        self.assertNotIn("systemctl enable --now awg-quick@awg0", ls)

    def test_folder_aside_switched_off(self):
        shutil.rmtree(self.etc)
        self.cut(status="created")
        self.off_record()
        r, ls = self.recover()
        self.assertIn("MOVED=1", r.stdout)
        self.assertEqual(self.get_state()["amnezia-awg2"]["status"], "created")
        rec = self.record()
        self.assertEqual((rec["mode"], rec["name"], rec["policy"]), ("container", "amnezia-awg2", "always"))
        # запись уже переписана переносом: снова не запускать
        r, ls = self.recover()
        self.assertEqual(self.get_state()["amnezia-awg2"]["status"], "created")

    def test_no_mark_nothing(self):
        r, ls = self.recover()
        self.assertIn("MOVED=0 MODE=container PREV=container", r.stdout)
        self.assertEqual(ls, [])


class LeaveBlockTest(_HostBase):
    """Блок «тот же переход» (app.leave --host) — и когда папки хоста уже нет (перенос, новый сервер вместо прежнего): правила
    панели и туннели выходов режима хоста — с хоста прочь; отметка переноса остаётся до запуска новой панели (Ч4б.02)."""
    BLK = between("# After a move of the host's server into our container (move_host)",
                  "\n# ------------------------------------------------------------------ port 80")

    def run_blk(self, prev="host"):
        open(self.mark, "w").close()
        return self.run_sh(self.vars() + 'wg_subnet_clash() { echo CLASH; }\n'
                           + f"AWG_MODE=container; PREV_AWG_MODE={prev}\n" + self.BLK)

    def test_folder_aside_rules_still_go(self):
        shutil.rmtree(self.etc)
        r, ls = self.run_blk()
        self.assertTrue([x for x in ls if "app.leave --host" in x], ls)
        self.assertIn("Taking the panel's rules of host mode off the host", r.stdout)
        self.assertTrue(os.path.exists(self.mark))

    def test_folder_there_as_before(self):
        r, ls = self.run_blk()
        self.assertIn("Stopping the AmneziaWG server on the host", r.stdout)

    def test_not_after_container_mode(self):
        r, ls = self.run_blk("container")
        self.assertEqual(ls, [])


# ============================================================ вопрос и «новый сервер»
QUESTION = (sh_fn("envget") + sh_fn("choose") + sh_fn("our_container")
            + 'ask() { printf "%s" "$1"; REPLY="${ANSWER:-$2}"; }\n'
            + 'ask_install() { echo ASK_INSTALL; INSTALL_AWG=container; AWG_MODE=container; }\n'
            + between('[ -n "${AWGR_MODE:-}" ] && AWG_MODE="$AWGR_MODE"', "# A server on the host puts the panel's rules in by itself")
            + 'echo "MODE=$AWG_MODE HOST_MOVE=$HOST_MOVE REPLACE=${REPLACE_HOST:-0}"\n')


class QuestionTest(_HostBase):
    def q(self, reconf=1, mode="host", prev="host", **env):
        # есть ответ — есть и терминал: без него reconfigure не спрашивает (Я8а.01)
        body = (self.vars() + f'have_tty() {{ return {int("ANSWER" not in env)}; }}\n' + f'RECONF={reconf}; AWG_MODE={mode}; PREV_AWG_MODE={prev}; AMN=""; AMN_STOPPED=""\n'
                'ACCESS=""; BROKEN=""; MOVE_FROM=""; INSTALL_AWG=""; HOST_MOVE=0\n' + QUESTION)
        r, _ = self.run_sh(body, **env)
        return r.stdout

    def test_move_offered(self):
        out = self.q(ANSWER="2")
        self.assertIn("2) Move this server into the panel's own container: client configs keep working", out)
        self.assertIn("MODE=container HOST_MOVE=1 REPLACE=0", out)
        self.assertNotIn("ASK_INSTALL", out)

    def test_keep_by_default(self):
        self.assertIn("MODE=host HOST_MOVE=0", self.q())

    def test_new_server_third(self):
        out = self.q(ANSWER="3")
        self.assertIn("ASK_INSTALL", out)
        self.assertIn("HOST_MOVE=0 REPLACE=1", out)
        out = self.q(AWGR_REPLACE="yes")
        self.assertIn("ASK_INSTALL", out)
        self.assertNotIn("What should the panel manage", out)

    def test_from_the_environment_after_host_mode(self):
        out = self.q(AWGR_MODE="container")
        self.assertIn("MODE=container HOST_MOVE=1", out)
        self.assertNotIn("ASK_INSTALL", out)
        self.assertIn("ASK_INSTALL", self.q(AWGR_MODE="container", AWGR_REPLACE="yes"))
        self.assertIn("ASK_INSTALL", self.q(AWGR_MODE="container", prev="container"))   # не после режима хоста — как раньше
        os.remove(os.path.join(self.etc, "awg0.conf"))
        self.assertIn("ASK_INSTALL", self.q(AWGR_MODE="container"))                       # сервера на хосте нет


class FreshAfterHostModeTest(_HostBase):
    """Новый сервер в контейнере после режима хоста («A new AmneziaWG server instead», AWGR_REPLACE): прежние файлы своего
    контейнера — в сторону, новые ключи (раньше брался сервер дня перехода на хост — с его портом и клиентами)."""
    ASK = (sh_fn("ask") + sh_fn("choose") + sh_fn("port_busy") + sh_fn("awg_port_problem") + sh_fn("awg_random_problem")
           + sh_fn("random_port") + sh_fn("saved_port") + sh_fn("ask_port") + sh_fn("replaced_port") + sh_fn("conf_port")
           + 'AWG_AVOID=" 1194 "\n' + sh_fn("ask_install") + 'ask_install; echo "HOW=$INSTALL_AWG PORT=$AWG_PORT FRESH=${SRV_FRESH:-0}"\n')

    def test_saved_port_only_outside_host_mode(self):
        r, _ = self.run_sh("PREV_AWG_MODE=container\n" + self.ASK)
        self.assertIn("HOW=container PORT=21892 FRESH=0", r.stdout)         # контейнер пропал в режиме контейнера — тот же
        r, _ = self.run_sh("PREV_AWG_MODE=host\n" + self.ASK)
        self.assertIn("FRESH=1", r.stdout)
        self.assertNotIn("PORT=21892", r.stdout)

    def test_install_sets_the_old_files_aside(self):
        body = (sh_fn("run_server_container") + sh_fn("router_up") + sh_fn("dns_nets_of") + sh_fn("app_left")
                + 'link_input_ip() { echo 10.255.255.243; }\nIMAGE=awg-router:latest; AWG_PORT=4321\n'
                + 'INSTALL_AWG=container; SRV_FRESH=1\n' + block('if [ "$INSTALL_AWG" = container ]; then'))
        r, ls = self.run_sh(body)
        self.assertEqual(len(self.aside("old")), 1, r.stdout + r.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.srv, "awg0.conf")))   # новый сервер — initserver в пустую папку
        r, ls = self.run_sh(body.replace("SRV_FRESH=1", "SRV_FRESH=0"))
        self.assertEqual(len(self.aside("old")), 1)


# ============================================================ модуль переноса
class MovehostOwnTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.src, self.out = os.path.join(self.d, "src"), os.path.join(self.d, "out")
        os.makedirs(self.src)
        os.makedirs(self.out)
        with open(os.path.join(self.src, "awg0.conf"), "w") as f:
            f.write(HOST_CONF)
        with open(os.path.join(self.src, "clientsTable"), "w") as f:
            f.write(json.dumps([{"clientId": "A" * 43 + "=", "userData": {"clientName": "Phone"}}]))
        with open(os.path.join(self.src, "awgr-hold-awg0.nft"), "w") as f:
            f.write("table ip awgr {}\n")
        self.off = os.path.join(self.d, "awg-off.json")
        p = mock.patch.object(system, "AWG_OFF", self.off)
        p.start()
        self.addCleanup(p.stop)

    def conf(self):
        with open(os.path.join(self.out, "awg0.conf")) as f:
            return f.read()

    def test_check_own_with_a_server_on_the_host(self):
        t = mock.Mock(exists=True)
        with mock.patch.object(movehost, "host_target", return_value=t):
            self.assertEqual(movehost.check(self.src, own=True), "port=51820 clients=2")
            with self.assertRaises(movehost.MoveError):
                movehost.check(self.src)
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(movehost.main(["check", self.src, "own"]), 0)
            self.assertIn("port=51820", out.getvalue())

    def test_host_server_into_own(self):
        self.assertEqual(movehost.to_own(self.src, self.out), "port=51820 clients=2")
        self.assertEqual(sorted(os.listdir(self.out)), ["awg0.conf", "clientsTable"])   # файлов «до панели» — нет
        text = self.conf()
        sc = awgserver.parse(text)
        self.assertEqual(sc.get("PrivateKey"), KEY)
        self.assertEqual(sc.get("Address"), "10.8.1.1/24")
        self.assertFalse([k for k, _ in sc.iface if k in ("PostUp", "PostDown", "SaveConfig")])   # NAT хоста — не нужен
        self.assertIn("#awgr:disabled", text)                                # отключённый клиент — тоже
        self.assertIn("C" * 43, text)

    def test_switched_off_takes_the_pending_change_along(self):
        with open(self.off, "w") as f:
            json.dump({"mode": "host", "last": HOST_CONF.replace("51820", "40000").replace("Jc = 4", "Jc = 7")}, f)
        self.assertEqual(movehost.to_own(self.src, self.out, off=True), "port=40000 clients=2 new=51820")
        sc = awgserver.parse(self.conf())
        self.assertEqual((sc.get("ListenPort"), sc.get("Jc")), ("51820", "4"))
        self.assertFalse([k for k, _ in sc.iface if k in ("PostUp", "PostDown", "SaveConfig")])
        self.assertEqual(len(sc.peers), 2)                                  # клиенты — нынешние
        out2 = os.path.join(self.d, "out2")
        os.makedirs(out2)
        with redirect_stdout(io.StringIO()) as o:
            self.assertEqual(movehost.main(["own", self.src, out2, "--off"]), 0)
        self.assertIn("port=40000", o.getvalue())                           # установщик передаёт --off — модуль его берёт

    def test_not_off_keeps_the_config(self):
        with open(self.off, "w") as f:
            json.dump({"mode": "host", "last": HOST_CONF.replace("51820", "40000")}, f)
        self.assertEqual(movehost.to_own(self.src, self.out), "port=51820 clients=2")
        with open(self.off, "w") as f:                                       # запись о контейнере — не о хосте
            json.dump({"mode": "container", "name": "x", "last": HOST_CONF.replace("51820", "40000")}, f)
        self.assertEqual(movehost.to_own(self.src, self.out, off=True), "port=51820 clients=2")


class LeaveHostMovedTest(unittest.TestCase):
    """После переноса папка хоста отложена: app.leave --host ничего не останавливает, но правила панели убирает, а запись
    выключенного, уже переписанную на свой контейнер, не трогает."""

    def test_rules_go_record_stays(self):
        from app import leave, routernet
        import signal
        self.addCleanup(signal.signal, signal.SIGHUP, signal.getsignal(signal.SIGHUP))
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        off = os.path.join(d, "awg-off.json")
        with open(off, "w") as f:
            json.dump({"mode": "container", "name": "amnezia-awg2", "own": True, "policy": "always"}, f)
        calls = []

        class T:
            def __init__(self, iface):
                self.iface, self.exists = iface, False

            def native(self, cmd, **kw):
                calls.append(" ".join(cmd))
                return subprocess.CompletedProcess(cmd, 0, "", "")

            def host_path(self, p):
                return os.path.join(d, "gone", os.path.basename(p))

        eng = mock.Mock()
        eng.teardown.side_effect = lambda: calls.append("TEARDOWN")
        with mock.patch.object(system, "HostTarget", T), mock.patch.object(system, "AWG_OFF", off), \
                mock.patch("app.engine.Engine", return_value=eng), mock.patch("app.store.Store"), \
                mock.patch.object(routernet, "clean_input", side_effect=lambda t: calls.append("CLEAN")), \
                mock.patch("app.socksbox.remove", return_value=[]), redirect_stdout(io.StringIO()):
            self.assertEqual(leave.main(["--host"]), 0)
        self.assertEqual(calls, ["TEARDOWN", "CLEAN"])
        self.assertTrue(os.path.exists(off))



# ============================================================ часть 6в (стенд audit-tmp-236c): Н8, Н9, Н10
MODE_BLOCK = between("# A switch of the mode (Н8)", "# Written beside, and takes its place")


class ModeFromTest(_HostBase):
    """Н8: .env называет новый режим с начала перехода. Обрыв (или остановка «нет образа») до отметки переноса оставлял его
    так, и следующий запуск считал переход сделанным: та же команда делала новый контейнер из прежних файлов на занятом
    сервером хоста порту (стенд hmcut-chk: код 1, служба WireGuard хоста рядом с панелью режима контейнера)."""

    def recover(self, **env):
        return self.run_sh(self.vars() + RECOVER + 'echo "MOVED=$HOST_MOVED MODE=$AWG_MODE PREV=$PREV_AWG_MODE"\n', **env)

    def write(self, prev, new):
        return self.run_sh(self.vars() + f'PREV_AWG_MODE="{prev}"; AWG_MODE="{new}"\n' + MODE_BLOCK)

    def keep(self, mode):
        with open(self.mode_from, "w") as f:
            f.write(mode + "\n")

    def test_switch_keeps_the_mode_before(self):
        self.write("host", "container")
        with open(self.mode_from) as f:
            self.assertEqual(f.read().strip(), "host")
        self.assertEqual(os.stat(self.mode_from).st_mode & 0o077, 0)

    def test_no_switch_no_mark(self):
        for prev, new in (("container", "container"), ("host", "host"), ("", "container")):
            with self.subTest(prev=prev, new=new):
                self.write(prev, new)
                self.assertFalse(os.path.exists(self.mode_from))

    def test_cut_before_the_move_back_to_the_mode_before(self):
        self.keep("host")                       # .env уже «container», сервер на хосте работает
        r, ls = self.recover()
        self.assertIn("MOVED=0 MODE=host PREV=host", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.env_mode(), "host")
        self.assertFalse(os.path.exists(self.mode_from))
        self.assertIn("was stopped before it was done", r.stdout)
        self.assertEqual(ls, [])                # ничего, кроме .env: сервер хоста и так работает

    def test_same_mode_nothing_said(self):
        self.keep("container")
        r, _ = self.recover()
        self.assertIn("MOVED=0 MODE=container PREV=container", r.stdout)
        self.assertNotIn("stopped before", r.stdout)
        self.assertFalse(os.path.exists(self.mode_from))

    def test_the_move_mark_decides(self):
        # перенос дошёл до своей отметки и за точку невозврата: его доводит своя отметка, режим «до перехода» — нет
        shutil.rmtree(self.etc)
        open(self.mark, "w").close()
        self.set_state({"amnezia-awg2": {"status": "exited", "policy": "no", "mounts": ["/lib/modules", self.srv]}})
        self.keep("host")
        r, _ = self.recover()
        self.assertIn("MOVED=1 MODE=container PREV=host", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.env_mode(), "container")
        self.assertFalse(os.path.exists(self.mode_from))

    def test_garbage_ignored(self):
        self.keep("'; touch /tmp/x #")
        r, _ = self.recover()
        self.assertEqual(self.env_mode(), "container")
        self.assertFalse(os.path.exists(self.mode_from))

    def test_order_in_the_installer(self):
        i = SH.index(MODE_BLOCK)
        self.assertLess(SH.index('cat > "$ENV_NEW" <<EOF', i) - i, 1500)   # перед записью .env
        self.assertLess(SH.index("\nrecover_cut\n"), SH.index('PREV_AWG_MODE="$AWG_MODE"'))
        # Ч4б.02: отметки — до запуска новой панели, не раньше: после отключения посередине вернётся прежняя (always)
        end = SH.index('rm -f "${HOST_MOVE_MARK:-}" "${MODE_FROM:-}"')
        up = SH.index('docker compose up -d --no-build --force-recreate >"$DIR/data/up.log" 2>&1 || {')
        self.assertLess(up, end)
        self.assertLess(end, SH.index("Waiting for start-up and the certificate"))
        main = SH[SH.index('AWG_MODE="$(envget AWG_MODE)"; ACCESS='):end]
        self.assertEqual(re.findall(r"^.*rm -f.*(?:MODE_FROM|HOST_MOVE_MARK).*$", main, re.M),
                         ['  rm -f "${MODE_FROM:-}"                      # nothing has moved yet',      # .env не записался (Я8а.09)
                          '    rm -f "$HOST_MOVE_MARK"; rm -rf "$tmp"',       # перенос не вышел: всё назад
                          '  rm -f "${HOST_MOVE_MARK:-}"',                      # начат обратный: первый уже доведён (Ш1.09)
                          '    rm -f "$MODE_FROM"     # nothing has moved: the mode before this run again'])


class UdpBusyTest(_HostBase):
    """Н9: порт сервера AmneziaWG — UDP; слушатель TCP на том же номере (сайт на TCP 443 рядом с AmneziaWG на UDP 443)
    переносу не мешает (стенд hmbusy-tcp: «UDP port … is taken by another program», перенос отказан)."""

    def busy(self, **env):
        r, _ = self.run_sh(sh_fn("port_busy") + sh_fn("udp_busy")
                           + 'port_busy 51820 && echo P; udp_busy 51820 && echo U; true\n', **env)
        return r.stdout.split()

    def test_tcp_on_the_number(self):
        self.assertEqual(self.busy(SS_TCP="51820"), ["P"])
        self.assertEqual(self.busy(SS_BUSY="51820"), ["P", "U"])
        self.assertEqual(self.busy(SS_BUSY="5182"), [])

    def test_move_with_tcp_on_the_number(self):
        r, _ = self.run_sh(self.vars() + 'AMN=""; AMN_STOPPED=""; AWG_MODE=container\n' + MOVE
                           + 'move_host; echo "rc=$? MODE=$AWG_MODE"\n', SS_TCP="51820")
        self.assertIn("rc=0 MODE=container", r.stdout, r.stdout + r.stderr)
        self.assertNotIn("taken by another program", r.stdout)

    def test_awg_port_check_is_udp(self):
        self.assertIn("udp_busy", sh_fn("awg_port_problem"))
        self.assertIn('udp_busy "$port"', sh_fn("move_host"))


class UninstallRecoverTest(unittest.TestCase):
    """Н10: удаление после оборванного переноса находило ни контейнер, ни сервер хоста (обрыв hm3 — сервер хоста стоял до
    перезагрузки, правила режима хоста оставались; hm7 — свой с политикой «no» после перезагрузки не вставал никогда):
    сначала — то же «довести или вернуть», что у любого запуска установщика, и только потом — что удалять."""

    def test_recover_first(self):
        u = sh_fn("uninstall")
        self.assertLess(u.index("recover_cut"), u.index('amn="$(docker ps -a'))
        self.assertLess(SH.index("recover_cut() {"), SH.index("uninstall() {"))
        for f in ("awg_off_mode", "awg_off_to_container", "router_made_go", "our_container"):
            self.assertLess(SH.index(f + "() {"), SH.index("uninstall() {"), f)


if __name__ == "__main__":
    unittest.main()

"""Перенос сервера AWG из контейнера на хост (app.movehost и шаги install.sh), удаление панели с вопросом о
сервере AWG и пустой контейнер Amnezia (issue #25).

python3 -m unittest discover tests
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app import awgserver, config, movehost, system  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
K = lambda c: c * 43 + "="       # noqa: E731 — ключ нужной формы

CONTAINER_CONF = f"""[Interface]
PrivateKey = {K("A")}
Address = 10.8.1.0/24
ListenPort = 41234
Jc = 4
H1 = 123456
PostUp = iptables -A INPUT -j ACCEPT
# I1 = <b 0x01>

[Peer]
PublicKey = {K("B")}
PresharedKey = {K("C")}
AllowedIPs = 10.8.1.2/32

#awgr:disabled
#[Peer]
#PublicKey = {K("D")}
#AllowedIPs = 10.8.1.3/32
"""



# Система для кусков удаления (этап 2.4, часть 6б): ни одной настоящей команды, которая меняет систему
SAFE_SYSTEM = (
    "export AWGR_APT_SRC=/nonexistent/src AWGR_APT_KEYS=/nonexistent/keys AWGR_APT_LISTS=/nonexistent/lists\n"
    "AWG_SYS=/nonexistent; MODLOAD=/nonexistent/m; PANIC_CONF=/nonexistent/p; MODBLOCK=/nonexistent/b\n"
    'rmmod() { echo "rmmod $*" >> "$DOCKER_LOG"; }; apt-get() { echo "apt-get $*" >> "$DOCKER_LOG"; }\n'
    'ufw() { echo "ufw $*" >> "$DOCKER_LOG"; }; sysctl() { :; }; dpkg() { return 1; }; apt-mark() { :; }\n')

class MoveHostTest(unittest.TestCase):
    """Файлы контейнера → сервер на хосте: те же ключи, порт, параметры и клиенты; NAT — панели."""

    def setUp(self):
        self.root = tempfile.mkdtemp()                 # «корень хоста»
        self.src = tempfile.mkdtemp()                  # копия /opt/amnezia/awg (docker cp)
        self.addCleanup(shutil.rmtree, self.root)
        self.addCleanup(shutil.rmtree, self.src)
        with open(os.path.join(self.src, "awg0.conf"), "w") as f:
            f.write(CONTAINER_CONF)
        with open(os.path.join(self.src, "clientsTable"), "w") as f:
            json.dump([{"clientId": K("B"), "userData": {"clientName": "Phone"}}], f)
        self.cmds, self.up = [], [True]
        root = self.root

        class FakeHost(system.HostTarget):
            def host_path(s, p):
                return root + p

            def native(s, cmd, **kw):
                self.cmds.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, "", "")

            def is_up(s):
                return self.up[0]
        self.patches = [mock.patch.object(movehost, "host_target", lambda: FakeHost(movehost.IFACE)),
                        mock.patch.object(system, "install_host_runtime"),
                        mock.patch.object(system, "open_firewall_udp"),
                        mock.patch.object(movehost.time, "sleep")]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def host_file(self, name):
        with open(f"{self.root}{config.HOST_AWG_DIR}/{name}") as f:
            return f.read()

    def test_check(self):
        self.assertEqual(movehost.check(self.src), "port=41234 clients=2")

    def test_install_never_overwrites_a_host_server(self):
        """Л4.18: на хосте уже есть сервер — перенос отказывает и его конфиг (ключи, клиенты) не трогает."""
        os.makedirs(f"{self.root}{config.HOST_AWG_DIR}")
        with open(f"{self.root}{config.HOST_AWG_DIR}/awg0.conf", "w") as f:
            f.write("[Interface]\nPrivateKey = THE-HOST-ONE\n")
        with self.assertRaises(movehost.MoveError):
            movehost.install(self.src)
        self.assertEqual(self.host_file("awg0.conf"), "[Interface]\nPrivateKey = THE-HOST-ONE\n")
        self.assertFalse(os.path.exists(f"{self.root}{config.HOST_AWG_DIR}/clientsTable"))
        self.assertEqual(self.cmds, [])

    def test_install_keeps_server_and_clients(self):
        self.assertEqual(movehost.install(self.src), "port=41234 clients=2")
        sc = awgserver.parse(self.host_file("awg0.conf"))
        self.assertEqual(sc.get("PrivateKey"), K("A"))
        self.assertEqual((sc.get("ListenPort"), sc.get("Jc"), sc.get("H1")), ("41234", "4", "123456"))
        self.assertEqual({p.public_key: p.enabled for p in sc.peers}, {K("B"): True, K("D"): False})      # отключённый клиент так и остался
        self.assertEqual(sc.peer(K("B")).psk, K("C"))
        self.assertIn("MASQUERADE", sc.get("PostUp"))              # NAT панели вместо хуков контейнера
        self.assertNotIn("-A INPUT", sc.get("PostUp"))
        self.assertIn("# I1 = <b 0x01>", self.host_file("awg0.conf"))
        self.assertIn("Phone", self.host_file("clientsTable"))
        self.assertIn(["systemctl", "enable", "--now", "awg-quick@awg0"], self.cmds)
        system.open_firewall_udp.assert_called_once_with(mock.ANY, 41234)       # порт этого сервера, а не 51820 (Я13б.17)
        with self.assertRaises(movehost.MoveError):                # второй раз — уже есть на хосте
            movehost.check(self.src)

    def test_interface_not_up_and_undo(self):
        self.up[0] = False
        with self.assertRaises(movehost.MoveError):
            movehost.install(self.src)
        movehost.undo()
        self.assertIn(["systemctl", "disable", "--now", "awg-quick@awg0"], self.cmds)
        left = os.listdir(f"{self.root}{config.HOST_AWG_DIR}")
        self.assertNotIn("awg0.conf", left)                         # сервер на хосте снова «не найден»
        self.assertTrue(any(n.startswith("awg0.conf.failed-") for n in left))

    def test_bad_source(self):
        os.remove(os.path.join(self.src, "awg0.conf"))
        with self.assertRaises(movehost.MoveError):
            movehost.check(self.src)
        with open(os.path.join(self.src, "wg0.conf"), "w") as f:   # старый контейнер amnezia-awg
            f.write(CONTAINER_CONF.replace("ListenPort = 41234\n", ""))
        with self.assertRaises(movehost.MoveError) as cm:
            movehost.check(self.src)
        self.assertIn("listen port", str(cm.exception))
        self.assertEqual(movehost.main(["check", self.src]), 1)
        self.assertEqual(movehost.main(["nope"]), 2)


DOCKER = r"""#!/usr/bin/env bash
# поддельный docker: журнал вызовов, состояние контейнеров — файлы в $STATE
echo "docker $*" >> "$DOCKER_LOG"
# status-<имя>: состояния по строке на вызов inspect (последнее остаётся); exec-<имя>: коды docker exec так же
pop() { [ -s "$1" ] || return 1; head -1 "$1"; [ "$(wc -l < "$1")" -gt 1 ] && sed -i 1d "$1"; return 0; }
status() { [ -s "$STATE/status-$1" ] && { head -1 "$STATE/status-$1"; return; }
           [ -f "$STATE/run/$1" ] && echo running || echo exited; }
case "$1" in
  ps)      [ "${2:-}" = -a ] && ls "$STATE/all" 2>/dev/null || ls "$STATE/run" 2>/dev/null ;;
  exec)    rc=$(pop "$STATE/exec-$2") && exit "$rc"
           # как настоящий: не работающий контейнер — ошибка демона с кодом 1, как у «нет файла»
           [ "$(status "$2")" = running ] || { echo "Error response from daemon: container $2 is $(status "$2")" >&2; exit 1; }
           [ -f "$STATE/conf-$2" ] && exit 0
           case "$*" in *"exit 3"*) exit 3 ;; esac; exit 1 ;;   # busybox ls без файла — 1
  update)  exit 0 ;;
  stop)    [ -f "$STATE/all/$2" ] || exit 1; rm -f "$STATE/run/$2" ;;
  start)   [ -f "$STATE/all/$2" ] && [ -z "${NO_START:-}" ] && touch "$STATE/run/$2" ;;
  rename)  [ -f "$STATE/all/$2" ] || exit 1; mv "$STATE/all/$2" "$STATE/all/$3"; rm -f "$STATE/run/$2"
           [ -f "$STATE/conf-$2" ] && mv "$STATE/conf-$2" "$STATE/conf-$3"; exit 0 ;;
  inspect) case "$3" in
             *Mounts*) cat "$STATE/mounts-$4" 2>/dev/null ;;
             *State.Status*) [ -f "$STATE/all/$4" ] || exit 1; pop "$STATE/status-$4" || status "$4" ;;
             *RestartPolicy*) echo always ;;
             *Image*) echo sha256:img ;;
           esac ;;
  cp)      case "$2" in *:/opt/amnezia/awg/.) [ -f "$STATE/all/${2%%:*}" ] && exit "${CP_RC:-0}" ;; esac; exit 1 ;;     # не любой путь
  rm)      n="${*: -1}"; [ -f "$STATE/all/$n" ] || exit 1                             # нет такого — ошибка, работающий — только с -f
           case " $* " in *" -f "*) ;; *) [ ! -f "$STATE/run/$n" ] || exit 1 ;; esac
           rm -f "$STATE/all/$n" "$STATE/run/$n" ;;
  image)   [ -z "${NO_IMAGE:-}" ]; exit $? ;;
  network) [ "$2" = inspect ] && echo link ;;            # сеть связи есть, и она панели
  compose) shift; case "$1" in
             run) for a in "$@"; do last="$a"; done
                  # Compose 5.x печатает в stderr строки о контейнере, который создаёт для run (этап 2.3, часть 6в2)
                  [ -n "${COMPOSE_NOISE:-}" ] && printf ' Container awg-router-awg-router-run-1 Creating\n Container awg-router-awg-router-run-1 Created\n' >&2
                  case "$*" in
                    *"movehost check"*) echo "port=41234 clients=2"; exit "${CHECK_RC:-0}" ;;
                    *"movehost install"*) [ "${INSTALL_RC:-0}" = 0 ] && echo "port=41234 clients=2" \
                                             || echo "the awg0 interface did not come up"; exit "${INSTALL_RC:-0}" ;;
                  esac ;;
           esac ;;
esac
exit 0
"""


class InstallerMoveTest(unittest.TestCase):
    """install.sh: выбор «перенести на хост», пустой контейнер, шаг переноса с откатом, удаление."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.state = os.path.join(self.tmp, "state")
        for d in ("all", "run"):
            os.makedirs(os.path.join(self.state, d))
        bindir = os.path.join(self.tmp, "bin")
        os.makedirs(bindir)
        for name, text in (("docker", DOCKER), ("systemctl", "#!/bin/sh\necho \"systemctl $*\" >> \"$DOCKER_LOG\"\n"),
                           ("ip", "#!/bin/sh\nexit 1\n"), ("iptables", "#!/bin/sh\nexit 1\n")):      # не настоящие: тесты идут от root
            with open(os.path.join(bindir, name), "w") as f:
                f.write(text)
            os.chmod(os.path.join(bindir, name), 0o755)
        self.log = os.path.join(self.tmp, "docker.log")
        self.env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "DOCKER_LOG": self.log,
                    "STATE": self.state}
        for k in ("AWGR_MODE", "AWGR_MOVE", "AWGR_INSTALL", "AWGR_AWG_PORT", "AWGR_REPLACE"):
            self.env.pop(k, None)
        with open(os.path.join(ROOT, "install.sh")) as f:
            self.sh = f.read()

    def container(self, name, conf=True, ours=False):
        open(os.path.join(self.state, "all", name), "w").close()
        open(os.path.join(self.state, "run", name), "w").close()
        if conf:
            open(os.path.join(self.state, f"conf-{name}"), "w").close()
        if ours:
            with open(os.path.join(self.state, f"mounts-{name}"), "w") as f:
                f.write(f"{self.tmp}/awg-server/data\n")

    def part(self, start, end):
        a = self.sh.index(start)
        return self.sh[a:self.sh.index(end, a)]

    def stubs(self):
        c = self.sh.index("choose() {")
        return (self.sh[self.sh.index("ask() {"):self.sh.index("\n}\n", self.sh.index("ask() {")) + 3] +
                self.sh[c:self.sh.index("\n}\n", c) + 3] +
                textwrap.dedent(f"""\
                    DIR="{self.tmp}"; ENV_FILE="$DIR/.env"; SRV_DATA="$DIR/awg-server/data"; IMAGE=awg-router:latest
                    HOSTCONF="$DIR/etc/amnezia/amneziawg/awg0.conf"; HAVE_DOCKER=1; RECONF=${{RECONF:-0}}
                    HOST_UNIT="$DIR/etc/systemd/system/awg-quick@.service"; HOST_BIN="$DIR/usr/local/bin"
                    WG_BIN="$DIR/usr/local/lib/awg-router"; NAME=awg-router; SRV_NAME=amnezia-awg2
                    WG_DATA="$DIR/awg-server/wg"; SOCKS_DATA="$DIR/awg-server/socks"
                    B=; N=; step() {{ echo "STEP $1"; }}; ok() {{ echo "OK $1"; }}; warn() {{ echo "WARN $1"; }}
                    die() {{ echo "DIE $1"; exit 1; }}
                    envget() {{ [ -f "$ENV_FILE" ] && grep -E "^$1=" "$ENV_FILE" | tail -1 | cut -d= -f2- || true; }}
                    random_port() {{ echo 41000; }}; port_busy() {{ return 1; }}; udp_busy() {{ return 1; }}; sleep() {{ :; }}
                    has_1270() {{ return 1; }}; router_up() {{ echo "ROUTER_UP $*"; }}
                    """) + "".join(self.part(f"{n}() {{", "\n}\n") + "\n}\n" for n in (
                        "own_session", "our_container", "app_autostart_back", "awg_port_problem", "replaced_port"))
                + "".join(self.part(f"{n}() {{", "\n") + "\n" for n in ("conf_port", "last_line"))
                + self.part("# ------------------------------------------------------------------ the AWG server on the host",
                                     "# ------------------------------------------------------------------ uninstall"))

    def run_sh(self, body, answers="", **env):
        open(self.log, "w").close()
        # ask читает /dev/tty: в тестах ответы идут из ANSWERS по одному (без терминала — по умолчанию)
        script = self.stubs() + textwrap.dedent("""\
            ask() { printf '%s' "$1"; REPLY="${ANSWERS%%,*}"; [ "$ANSWERS" = "${ANSWERS#*,}" ] && ANSWERS="" \
                    || ANSWERS="${ANSWERS#*,}"; REPLY="${REPLY:-$2}"; }
            have_tty() { [ -n "$TTY" ]; }
            """) + body
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", script], env={**self.env, "ANSWERS": answers, "TTY": answers, **env},
                           capture_output=True, text=True, timeout=30)
        # имя, которого нет, — ошибка теста или самого установщика, а не шум: опечатку в имени функции так и не увидели бы (Я13б.09)
        self.assertNotRegex(r.stderr, "command not found|unbound variable")
        with open(self.log) as f:
            return r.stdout + r.stderr, f.read()

    def mode_block(self):
        return self.part("# ------------------------------------------------------------------ AmneziaWG server",
                         'case "$INSTALL_AWG" in') + '\necho "MODE=$AWG_MODE MOVE=$MOVE_FROM INSTALL=$INSTALL_AWG"\n'

    def gone_block(self):
        """Прежний сервер уходит в последний миг (Ч4б.09): сам шаг — перед созданием нового или запуском панели."""
        return self.mode_block() + self.part("replaced_gone() {", "\n}\n") + "\n}\nreplaced_gone\n"

    def test_choose_move(self):
        self.container("amnezia-awg2")
        # 1.27.0, этап 2.3, часть 5а: у контейнера не панелью первым — перенос в свой контейнер панели, на хост — третий
        out, _ = self.run_sh(self.mode_block(), answers="3", RECONF="1")
        self.assertIn("Move this server to the host", out)
        self.assertIn("MODE=host MOVE=amnezia-awg2 INSTALL=", out)

    def test_move_from_env(self):
        self.container("amnezia-awg2")
        out, _ = self.run_sh(self.mode_block(), AWGR_MODE="host", AWGR_MOVE="yes")
        self.assertIn("MODE=host MOVE=amnezia-awg2", out)

    def test_new_host_server_still_possible(self):
        self.container("amnezia-awg2")
        out, _ = self.run_sh(self.mode_block(), answers="4", RECONF="1")
        self.assertIn("MODE=host MOVE= INSTALL=host", out)

    def test_empty_container_is_set_aside(self):
        # #25: папку /opt/awg-router удалили, а контейнер этого установщика работает без конфига и держит порт
        self.container("amnezia-awg2", conf=False, ours=True)
        out, log = self.run_sh(self.mode_block(), answers="2", RECONF="1")
        self.assertNotIn("docker rename", log)                      # вопросы ещё идут: ничего не тронуто
        out, log = self.run_sh(self.gone_block(), answers="2", RECONF="1")
        self.assertIn("has no AmneziaWG config", out)
        self.assertNotIn("Found an AmneziaWG server in the Docker container", out)
        self.assertIn("MODE=host MOVE= INSTALL=host", out)          # «на хосте» — уже без занятого порта
        self.assertIn("docker update --restart no amnezia-awg2", log)
        self.assertRegex(log, r"docker rename amnezia-awg2 amnezia-awg2-empty-\d{8}-\d{6}")

    # Л5.02, Л5.05: «конфига нет» — только ответ самого поиска; сервер приложения AmneziaVPN не заменяется молча
    def update_run(self, gone=False, **env):
        with open(os.path.join(self.tmp, ".env"), "w") as f:
            f.write("AWG_MODE=container\n")
        return self.run_sh(self.gone_block() if gone else self.mode_block(), **env)

    def changed_nothing(self, log):
        for cmd in ("docker rename", "docker update --restart no", "docker stop"):
            self.assertNotIn(cmd, log)

    def states(self, name, kind, *values):
        with open(os.path.join(self.state, f"{kind}-{name}"), "w") as f:
            f.write("".join(f"{v}\n" for v in values))

    def test_paused_app_container_is_not_replaced(self):
        self.container("amnezia-awg2")                     # контейнер приложения с конфигом, на паузе
        self.states("amnezia-awg2", "status", "paused")
        out, log = self.update_run()
        self.assertIn("DIE Container amnezia-awg2 is not running (status: paused): nothing was changed", out)
        self.assertNotIn("has no AmneziaWG config", out)
        self.changed_nothing(log)

    def test_restarting_container_is_waited_for(self):
        self.container("amnezia-awg2")
        self.states("amnezia-awg2", "status", "restarting", "restarting", "running")
        out, log = self.update_run()
        self.assertIn("MODE=container MOVE= INSTALL=\n", out)
        self.assertNotIn("DIE", out)
        self.changed_nothing(log)

    def test_daemon_error_is_not_no_config(self):
        # exec ответил 1 ошибкой демона (контейнер ушёл на паузу между inspect и exec) — это не «нет конфига»
        self.container("amnezia-awg2")
        self.states("amnezia-awg2", "exec", 1)
        out, log = self.update_run()
        self.assertIn("DIE Could not look into container amnezia-awg2 (docker exec failed: 1)", out)
        self.changed_nothing(log)
        self.assertEqual(log.count("docker exec"), 5)          # спрашивает снова, прежде чем остановиться

    def test_exec_failure_stops_and_changes_nothing(self):
        self.container("amnezia-awg2", ours=True)            # и у своего контейнера: 125–127 — не «нет конфига»
        self.states("amnezia-awg2", "exec", 126)
        out, log = self.update_run()
        self.assertIn("DIE Could not look into container amnezia-awg2 (docker exec failed: 126)", out)
        self.changed_nothing(log)
        self.states("amnezia-awg2", "exec", 126, 0)          # сбой прошёл со второй попытки — сервер найден
        out, log = self.update_run()
        self.assertIn("MODE=container MOVE= INSTALL=\n", out)
        self.changed_nothing(log)

    def test_app_container_without_config_needs_a_yes(self):
        self.container("amnezia-awg2", conf=False)           # не свой: без «да» не трогаем
        out, log = self.update_run()
        self.assertIn("DIE Container amnezia-awg2 has no AmneziaWG config: nothing was changed", out)
        self.changed_nothing(log)
        out, log = self.update_run(gone=True, AWGR_REPLACE="yes", AWGR_INSTALL="container", AWGR_AWG_PORT="42000")
        self.assertRegex(log, r"docker rename amnezia-awg2 amnezia-awg2-empty-\d{8}-\d{6}")
        self.assertIn("INSTALL=container", out)

    def test_app_container_that_does_not_start_needs_a_yes(self):
        self.container("amnezia-awg2")
        os.remove(os.path.join(self.state, "run", "amnezia-awg2"))   # остановлен и не поднимается
        out, log = self.update_run(NO_START="1")
        self.assertIn("DIE Container amnezia-awg2 does not start (status: exited", out)
        self.assertNotIn("INSTALL=container", out)
        self.changed_nothing(log)

    def move_block(self):
        return ('MODE_FROM="$DIR/data/mode-from"; mkdir -p "$DIR/data"\n' + self.part("hooks_note() {", "\n}\n") + "\n}\n" +
                self.part("awg_off_mode() {", "\n}\n") + "\n}\n" + self.part("awg_up() {", "# A move of the host's AmneziaWG server into our") +
                'LINK_NET=awgr-link\n' + self.part("dns_nets_of() {", "# Why our own container's server") +
                self.part("move_server() {", "\n}\n") + "\n}\n" +
                self.part('if [ -n "$MOVE_FROM" ]; then\n  step "Moving', "\nfi\n") + "\nfi\n" +
                'echo "MODE=$AWG_MODE"; cat "$ENV_FILE"\n')

    def test_move_step(self):
        self.container("amnezia-awg2")
        with open(os.path.join(self.tmp, ".env"), "w") as f:
            f.write("AWG_MODE=host\n")
        out, log = self.run_sh('MOVE_FROM=amnezia-awg2; AWG_MODE=host\n' + self.move_block())
        self.assertIn("AmneziaWG runs on the host: port=41234 clients=2", out)
        self.assertIn("MODE=host", out)
        order = [l.split()[1] + (" " + l.split()[2] if l.split()[1] == "compose" else "") for l in log.splitlines()]
        self.assertLess(order.index("stop"), [i for i, x in enumerate(order) if x == "compose run"][-1])
        self.assertRegex(log, r"docker rename amnezia-awg2 amnezia-awg2-moved-")
        self.assertIn("docker compose stop awg-router", log)

    def test_move_failure_puts_container_back(self):
        self.container("amnezia-awg2")
        with open(os.path.join(self.tmp, ".env"), "w") as f:
            f.write("AWG_MODE=host\n")
        out, log = self.run_sh('MOVE_FROM=amnezia-awg2; AWG_MODE=host\n' + self.move_block(), INSTALL_RC="1")
        self.assertIn("did not come up", out)
        self.assertIn("The server stays in container amnezia-awg2", out)
        self.assertIn("AWG_MODE=container", out)                    # .env и переменная — снова контейнер
        self.assertIn("movehost undo", log)
        self.assertRegex(log, r"docker rename amnezia-awg2-moved-\S+ amnezia-awg2")
        self.assertIn("docker update --restart always amnezia-awg2", log)
        self.assertIn("docker start amnezia-awg2", log)

    def test_move_lines_without_compose_noise(self):
        """Строки переноса — ответ модуля, а не строки Compose о контейнере run (часть 6в2, тестовый VPS: «✓ Server in
        amnezia-awg2:  Container awg-router-awg-router-run-… Creating» и ниже ещё строки)."""
        def fresh():                                            # каждый прогон — с нетронутым контейнером
            for d in ("all", "run"):
                shutil.rmtree(os.path.join(self.state, d))
                os.makedirs(os.path.join(self.state, d))
            self.container("amnezia-awg2")
            with open(os.path.join(self.tmp, ".env"), "w") as f:
                f.write("AWG_MODE=host\n")
        fresh()
        out, _ = self.run_sh('MOVE_FROM=amnezia-awg2; AWG_MODE=host\n' + self.move_block(), COMPOSE_NOISE="1")
        self.assertIn("OK Server in amnezia-awg2: port=41234 clients=2\n", out)
        self.assertIn("OK AmneziaWG runs on the host: port=41234 clients=2; client configs stay the same\n", out)
        self.assertNotIn("Container awg-router", "\n".join(l for l in out.splitlines() if l.startswith(("OK", "WARN"))))
        fresh()
        out, _ = self.run_sh('MOVE_FROM=amnezia-awg2; AWG_MODE=host\n' + self.move_block(), COMPOSE_NOISE="1",
                             INSTALL_RC="1")
        self.assertIn("WARN the awg0 interface did not come up\n", out)
        fresh()
        out, _ = self.run_sh('MOVE_FROM=amnezia-awg2; AWG_MODE=host; touch "$ENV_FILE"\n' + self.move_block(),
                             COMPOSE_NOISE="1", CHECK_RC="1")
        self.assertIn("WARN port=41234 clients=2\n", out)

    def test_move_check_failure_changes_nothing(self):
        self.container("amnezia-awg2")
        out, log = self.run_sh('MOVE_FROM=amnezia-awg2; AWG_MODE=host; touch "$ENV_FILE"\n' + self.move_block(),
                               CHECK_RC="1")
        self.assertNotIn("docker stop", log)
        self.assertNotIn("docker rename", log)

    def uninstall_block(self):
        # «убрать всё» (этап 2.4, часть 6б) трогает систему — модуль ядра, источник пакетов, ufw, kernel.panic: в тестах только
        # подделки и пути, которых нет (тесты идут и от root на машинах, где модуль и его источник стоят по-настоящему)
        return (SAFE_SYSTEM + self.part("docker_up() {", "# Is anything of 1.27.0 here that only")
                + self.part('RELAY=""\n', "# Host mode, and next to the server there a stopped")
                + self.part("our_container() {", "if [ \"$UNINSTALL\" = 1 ]") + "uninstall\n")

    def test_uninstall_keeps_own_server_and_warns_about_folder(self):
        self.container("amnezia-awg2", ours=True)
        out, log = self.run_sh(self.uninstall_block(), answers="yes,1")
        self.assertIn("The AmneziaWG server in container amnezia-awg2", out)
        self.assertNotIn("docker rm -f amnezia-awg2", log)
        self.assertIn("while it is in use", out)            # папку с ключами сервера — не удалять
        self.assertIn("python3 -m app.uninstall", log)
        # 1.27.0: маршрутизатор, его том и сеть связи — прочь и тогда, когда панель не смогла (повторно — безвредно)
        for x in ("docker rm -f awg-router-net", "docker volume rm awgr-router", "docker network rm awgr-link"):
            self.assertIn(x, log)

    def test_uninstall_without_the_panel_image_builds_nothing(self):
        """З9 проверки З: повторное удаление (образа панели уже нет) не собирает панель на месте ради её правил — их
        убрало прошлое удаление; файлы правил «до панели» убираются всё равно."""
        self.container("amnezia-awg2", ours=True)
        out, log = self.run_sh(self.uninstall_block(), answers="yes,1", NO_IMAGE="1")
        self.assertNotIn("compose run", log)
        self.assertIn("There is no panel image", out)
        self.assertNotIn("already took", out)               # «прошлое удаление уже сняло правила» — бывало неправдой (Ч4а.09)
        out, log = self.run_sh(self.uninstall_block(), answers="yes,1")
        self.assertIn("python3 -m app.uninstall", log)

    def test_uninstall_removes_own_server(self):
        self.container("amnezia-awg2", ours=True)
        out, log = self.run_sh(self.uninstall_block(), answers="yes,2")
        self.assertIn("docker rm -f amnezia-awg2", log)
        self.assertLess(log.index("app.uninstall"), log.index("docker rm -f"))   # правила убраны до сервера
        self.assertIn("Panel settings are kept in", out)

    def test_uninstall_leaves_amnezia_app_container(self):
        self.container("amnezia-awg2")                              # создан приложением AmneziaVPN
        out, log = self.run_sh(self.uninstall_block(), answers="yes")
        self.assertIn("was not made by the panel and stays", out)
        self.assertNotIn("what should happen to it", out)
        self.assertNotIn("docker rm -f amnezia-awg2", log)
        self.assertNotIn("docker restart", log)                     # перезапуск — только своему контейнеру

    def host_server(self, unit="Description=AmneziaWG via awg-quick for %I (AWG Router)\n"):
        """Сервер на хосте, как его ставит панель: конфиг, служба systemd и программы в /usr/local/bin."""
        for d in ("etc/amnezia/amneziawg", "etc/systemd/system", "usr/local/bin"):
            os.makedirs(os.path.join(self.tmp, d), exist_ok=True)
        open(os.path.join(self.tmp, "etc/amnezia/amneziawg/awg0.conf"), "w").close()
        with open(os.path.join(self.tmp, "etc/systemd/system/awg-quick@.service"), "w") as f:
            f.write(unit)
        for b in ("awg", "awg-quick", "amneziawg-go"):
            open(os.path.join(self.tmp, "usr/local/bin", b), "w").close()
        with open(os.path.join(self.tmp, ".env"), "w") as f:
            f.write("AWG_MODE=host\n")

    def removed(self):
        return [n for n in os.listdir(os.path.join(self.tmp, "etc/amnezia")) if n.startswith("amneziawg.removed-")]

    def test_uninstall_host_server(self):
        self.host_server()
        out, log = self.run_sh(self.uninstall_block(), answers="yes,2")
        self.assertIn("systemctl disable --now awg-quick@awg0", log)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "etc/amnezia/amneziawg")))
        # этап 2.4, часть 6б («убрать всё», вариант А владельца): сервер убран совсем, а не отложен копией с ключами
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "etc/amnezia")))
        # #27: и служба, и программы панели убраны — новая установка начнёт с чистого места
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "etc/systemd/system/awg-quick@.service")))
        self.assertEqual(os.listdir(os.path.join(self.tmp, "usr/local/bin")), [])
        self.assertIn("systemctl daemon-reload", log)

    def test_uninstall_leaves_foreign_awg_programs(self):
        self.host_server(unit="Description=WireGuard via wg-quick(8) for %I\n")
        self.run_sh(self.uninstall_block(), answers="yes,2")
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "etc/systemd/system/awg-quick@.service")))
        self.assertEqual(len(os.listdir(os.path.join(self.tmp, "usr/local/bin"))), 3)

    def test_uninstall_keeps_host_server_and_says_so(self):
        self.host_server()
        out, log = self.run_sh(self.uninstall_block(), answers="yes,1")
        self.assertIn("keeps running on the host", out)
        self.assertNotIn("systemctl disable", log)
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "etc/amnezia/amneziawg/awg0.conf")))

    def test_host_server_found_keep(self):
        # #27: сервер на хосте остался после удаления — установщик спрашивает, а не берёт молча
        self.host_server()
        out, log = self.run_sh(self.mode_block(), answers="1", RECONF="1")
        self.assertIn("Found an AmneziaWG server on the host", out)
        self.assertIn("MODE=host MOVE= INSTALL=", out)
        self.assertEqual(self.removed(), [])

    def test_host_server_found_replace(self):
        self.host_server()
        # 1.27.0, этап 2.3, часть 6б (Н5): второй — перенос этого сервера в свой контейнер, новый сервер — третий
        out, log = self.run_sh(self.mode_block(), answers="3,1", RECONF="1")
        self.assertIn("Where should the new tunnels run?", out)
        self.assertIn("MODE=container MOVE= INSTALL=container", out)
        # Ч4б.09: пока идут вопросы, скачивание и модуль, прежний сервер работает
        self.assertNotIn("systemctl", log)
        self.assertEqual(self.removed(), [])
        out, log = self.run_sh(self.gone_block(), answers="3,1", RECONF="1")
        self.assertLess(log.index("docker compose stop awg-router"), log.index("systemctl stop awg-quick@awg0"))
        self.assertIn("systemctl disable awg-quick@awg0", log)
        self.assertEqual(len(self.removed()), 1)

    def test_update_does_not_ask(self):
        self.host_server()                                       # .env уже говорит AWG_MODE=host
        out, log = self.run_sh(self.mode_block())
        self.assertNotIn("Found an AmneziaWG server", out)
        self.assertIn("MODE=host", out)

    def test_host_server_replace_cancel_changes_nothing(self):
        self.host_server()
        out, log = self.run_sh(self.mode_block(), answers="3,3", RECONF="1")
        self.assertNotIn("systemctl", log)
        self.assertEqual(self.removed(), [])
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "etc/amnezia/amneziawg/awg0.conf")))

    def test_host_server_replace_from_env(self):
        self.host_server()
        out, log = self.run_sh(self.gone_block(), AWGR_REPLACE="yes", AWGR_INSTALL="host", AWGR_AWG_PORT="42000",
                               RECONF="1")
        self.assertNotIn("What should the panel manage", out)
        self.assertIn("MODE=host MOVE= INSTALL=host", out)
        self.assertEqual(len(self.removed()), 1)

    def test_uninstall_needs_yes(self):
        self.container("amnezia-awg2", ours=True)
        out, log = self.run_sh(self.uninstall_block(), answers="no")
        self.assertIn("Cancelled", out)
        self.assertNotIn("compose", log)

    def test_helper_calls_installer(self):
        self.assertIn('uninstall)   exec bash "\\$DIR/install.sh" --uninstall ;;', self.sh)
        subprocess.run(["bash", "-n", os.path.join(ROOT, "install.sh")], check=True)


if __name__ == "__main__":
    unittest.main()

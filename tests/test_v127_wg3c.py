"""1.27.0, этап 2.2, часть 3в: установщик в режиме хоста со службой WireGuard `awg-router-wg` (стенд части 3в).

1. Новая панель не запустилась после обновления, а прежняя — до 1.27.0: служба WireGuard, которую успела сделать новая
   панель в режиме хоста (или её контейнер в режиме контейнера без маршрутизатора), уходит вместе с остальным устройством
   1.27.0 — прежняя панель о ней не знает (стенд: служба оставалась работать рядом с 1.26.0, «badlate-26-host»).
2. Режим контейнера после режима хоста (`--reconfigure`, «Этот контейнер»): служба WireGuard режима хоста уходит, ключи и
   клиенты остаются — панель делает из них вход WireGuard в контейнере (стенд: служба оставалась без присмотра панели, а
   контейнер WireGuard не запускался — её порт занят, «tocont-host»).
Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
W = "awgw0"

with open(os.path.join(ROOT, "install.sh")) as _f:
    SH = _f.read()


def sh_fn(name):
    """Функция оболочки из install.sh целиком (от `name() {` до первой строки `}`)."""
    a = SH.index(name + "() {")
    return SH[a:SH.index("\n}\n", a) + 3]


def block(start):
    """Кусок верхнего уровня install.sh: от строки `start` до её закрывающего `fi`."""
    a = SH.index(start)
    return SH[a:SH.index("\nfi\n", a) + 4]


FAKE_DOCKER = r"""#!/usr/bin/env bash
echo "docker $*" >> "$DOCKER_LOG"
case "$1" in
  container) [ "$2" = inspect ] || exit 0
             case "$3" in
               awg-router-net) [ "${ROUTER_THERE:-0}" = 1 ]; exit $? ;;
               awg-router-wg) [ "${WG_THERE:-0}" = 1 ]; exit $? ;;
               awg-router-socks) [ "${SOCKS_THERE:-0}" = 1 ]; exit $? ;;
             esac; exit 0 ;;
  network) [ "$2" = inspect ] && { [ "${NET_THERE:-0}" = 1 ] || exit 1; echo link; }; exit 0 ;;
  image) [ "$2" = inspect ] && { echo "sha256:new"; exit 0; }; exit 0 ;;
  run) exit "${RUN_RC:-0}" ;;
  compose) case "$*" in *app.leave*) echo "left the router"; exit "${LEAVE_RC:-0}" ;; esac; exit 0 ;;
esac
exit 0
"""
# systemctl, который умеет отказать (проверка Ц, урок «подделка, которая никогда не падает»): SYSTEMCTL_REFUSE — подстрока
# команды, на которой systemd «не ответил» (как обёртка стенда g2: только «disable --now awg-router-wg»)
FAKE_SYSTEMCTL = ('#!/bin/sh\necho "systemctl $*" >>"$DOCKER_LOG"\n'
                  'case "$*" in *"${SYSTEMCTL_REFUSE:-@@none@@}"*) echo "refused" >&2; exit 1 ;; esac\n')
# интерфейс после «остановки», в которой systemd отказал (или IP_UP), — на месте, иначе ушёл со службой
FAKE_IP = ('#!/bin/sh\necho "ip $*" >>"$DOCKER_LOG"\n'
           'case "$*" in "link show"*) [ -n "${SYSTEMCTL_REFUSE:-}${IP_UP:-}" ] ;; esac\n')


@unittest.skipUnless(shutil.which("bash") and shutil.which("flock"), "needs bash and flock")
class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        b = os.path.join(self.tmp, "bin")
        os.makedirs(b)
        for n, text in (("docker", FAKE_DOCKER), ("systemctl", FAKE_SYSTEMCTL), ("ip", FAKE_IP)):
            with open(os.path.join(b, n), "w") as f:
                f.write(text)
            os.chmod(os.path.join(b, n), 0o755)
        os.makedirs(os.path.join(self.tmp, "data"))
        self.log = os.path.join(self.tmp, "docker.log")
        self.unit = os.path.join(self.tmp, "awg-router-wg.service")
        self.wgd = os.path.join(self.tmp, "awg-server", "wg")
        os.makedirs(self.wgd)
        for n in (f"{W}.conf", "clientsTable", f"awgr-hold-{W}.nft", f"awgr-hold6-{W}.nft"):
            open(os.path.join(self.wgd, n), "w").close()
        # программы WireGuard панели — своя папка (Ц2-03; в тестах — во временной, не /usr/local/lib хоста)
        self.progs = os.path.join(self.tmp, "usr", "local", "lib", "awg-router")
        os.makedirs(os.path.join(self.progs, "bin"))
        for n in ("wg", "wg-quick"):
            open(os.path.join(self.progs, "bin", n), "w").close()
        self.wants = os.path.join(self.tmp, "multi-user.target.wants", "awg-router-wg.service")
        os.makedirs(os.path.dirname(self.wants))
        os.symlink(self.unit, self.wants)
        self.env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "DOCKER_LOG": self.log,
                    "WG_UNIT_FILE": self.unit, "WG_BIN": self.progs}

    def run_sh(self, body, **env):
        open(self.log, "w").close()
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", sh_fn("own_session") + body], env={**self.env, **env},
                           capture_output=True, text=True, timeout=30)
        with open(self.log) as f:
            return r, [ln for ln in f.read().splitlines()]

    def kept(self):
        return sorted(os.listdir(self.wgd))


class BadPanelHostTest(Base):
    """Новая панель не запустилась, прежняя — до 1.27.0 (`old_panel_router` → no): служба WireGuard режима хоста и
    контейнер WireGuard без маршрутизатора — то, что надо убрать, как маршрутизатор."""

    def body(self):
        return (f'DIR="{self.tmp}" WG_DATA="{self.wgd}" NAME=awg-router IMAGE=awg-router:latest OLD_IMAGE_ID=sha256:old '
                'ROUTER=awg-router-net LINK_NET=awgr-link\nwarn() { echo "WARN $1"; }; die() { echo "DIE $1"; exit 1; }\n'
                + sh_fn("panel_pause") + sh_fn("last_line") + sh_fn("old_panel_router") + sh_fn("link_mine") + sh_fn("has_1270") + sh_fn("socks_down")
                + sh_fn("host_unit_off") + sh_fn("wg_host_down") + sh_fn("exits_down") + sh_fn("router_down")
                + sh_fn("guard_down") + block('if [ ! -f "$DIR/data/status.json" ]; then'))

    def test_host_service_of_the_new_panel_goes(self):
        open(self.unit, "w").close()
        r, ls = self.badpanel(RUN_RC="3")
        stop = ls.index("docker compose stop awg-router")
        leave = next(i for i, x in enumerate(ls) if "app.leave" in x)
        off = ls.index("systemctl disable --now awg-router-wg")
        tag = ls.index("docker tag sha256:old awg-router:latest")
        self.assertLess(stop, leave)
        self.assertLess(leave, off)                     # панель (app.leave) — первой, оболочка добирает остальное
        self.assertLess(off, tag)                       # до возврата прежней панели
        self.assertFalse(os.path.exists(self.unit))
        self.assertEqual(self.kept(), [f"{W}.conf", "clientsTable"])        # ключ и клиенты — на месте
        self.assertIn("the previous one is started again", r.stdout)

    def test_wg_container_alone_goes(self):
        r, ls = self.badpanel(RUN_RC="3", WG_THERE="1")
        self.assertTrue(any("app.leave" in x for x in ls))
        self.assertIn("docker rm -f awg-router-wg", ls)

    def test_nothing_of_1270_nothing_to_do(self):
        r, ls = self.badpanel(RUN_RC="3")
        self.assertFalse(any("app.leave" in x for x in ls))
        self.assertNotIn("systemctl disable --now awg-router-wg", ls)
        self.assertIn("docker tag sha256:old awg-router:latest", ls)

    def test_previous_1270_keeps_the_service(self):
        open(self.unit, "w").close()
        for rc in ("0", "125"):                          # прежняя — 1.27.0+, или не узнать: ничего не убирать
            r, ls = self.badpanel(RUN_RC=rc)
            self.assertFalse(any("app.leave" in x for x in ls), rc)
            self.assertTrue(os.path.exists(self.unit), rc)

    def test_failed_leave_still_takes_the_service(self):
        """Перенос не удался (`app.leave` → 1), прежняя панель всё равно запускается: служба WireGuard уходит оболочкой —
        прежняя панель её не знает, а у неё бывают клиенты (ключи переживают откат; проверка Ц, Ц3-01: стенд g2 — 76 ответов
        сайта за мёртвым выходом). Раньше тест требовал обратного (решение 2026-12-06 пересмотрено владельцем 2026-12-07)."""
        open(self.unit, "w").close()
        r, ls = self.badpanel(RUN_RC="3", LEAVE_RC="1")
        off = ls.index("systemctl disable --now awg-router-wg")
        self.assertLess(next(i for i, x in enumerate(ls) if "app.leave" in x), off)
        self.assertLess(off, ls.index("docker tag sha256:old awg-router:latest"))
        self.assertFalse(os.path.exists(self.unit))
        self.assertEqual(self.kept(), [f"{W}.conf", "clientsTable"])        # ключ и клиенты — на месте
        self.assertIn("docker rm -f awg-router-net", ls)                     # и маршрутизатор: он без панели никому не нужен (Щ3.05)

    def badpanel(self, **env):
        return self.run_sh(self.body(), **env)


class ToContainerTest(Base):
    """Режим контейнера после режима хоста: служба WireGuard хоста прочь (ключи остаются), панель режима хоста перед этим
    остановлена — иначе её проход сделал бы службу снова."""

    def body(self, mode):
        return (f'DIR="{self.tmp}" WG_DATA="{self.wgd}" AWG_MODE={mode} NAME=awg-router\nstep() {{ echo "STEP $1"; }}; ok() {{ :; }}\n'
                + sh_fn("host_unit_off") + sh_fn("wg_host_down") + sh_fn("panel_pause")
                + block("# Container mode after host mode (--reconfigure"))

    def test_service_goes_keys_stay(self):
        open(self.unit, "w").close()
        r, ls = self.run_sh(self.body("container"))
        stop = ls.index("docker compose stop awg-router")
        off = ls.index("systemctl disable --now awg-router-wg")
        self.assertLess(stop, off)
        self.assertLess(off, ls.index("systemctl daemon-reload"))
        self.assertFalse(os.path.exists(self.unit))
        self.assertEqual(self.kept(), [f"{W}.conf", "clientsTable"])
        self.assertIn("Removing the WireGuard service", r.stdout)

    def test_host_mode_keeps_it(self):
        open(self.unit, "w").close()
        r, ls = self.run_sh(self.body("host"))
        self.assertEqual(ls, [])
        self.assertTrue(os.path.exists(self.unit))

    def test_no_service_nothing(self):
        r, ls = self.run_sh(self.body("container"))
        self.assertEqual(ls, [])
        self.assertEqual(len(self.kept()), 4)

    def test_before_the_panel_starts(self):
        # блок стоит до запуска панели в новом режиме: иначе панель режима контейнера уже не нашла бы порт свободным
        self.assertLess(SH.index("# Container mode after host mode (--reconfigure"), SH.index('step "Starting"'))


if __name__ == "__main__":
    unittest.main()

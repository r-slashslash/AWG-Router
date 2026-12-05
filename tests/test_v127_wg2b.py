"""1.27.0, этап 2.2, часть 2б — что нашли стенды установщика с входом WireGuard (уроки проверок Ф и Х).

Контейнер AmneziaWG, поставленный не панелью, после удаления панели: панель держит его политику перезапуска выключенной
и запускает его сама после своих правил (1.26.0, Л10.01). Если при последнем запуске Docker (перезагрузка) панели не
было — она остановлена, сломана, или удаление оборвалось отключением питания, — Docker его не запустил. Удаление
возвращало ему прежнюю политику и писало «starts on its own again», а он так и стоял: клиенты без VPN до следующей
перезагрузки (стенд части 2б: обрыв удаления, «перезагрузка», то же удаление снова — S2 не отвечал 120 с, после ещё одной
перезагрузки — через 3 с). Теперь удаление и режим хоста запускают его, если Docker сам запустил бы его при той
перезагрузке: политика «always», контейнер не работает и остановился раньше нынешнего запуска Docker. Откат — нет:
после него правила ставит прежняя панель."""
import os
import subprocess
import tempfile
import time
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as _f:
    SH = _f.read()


def sh_fn(name):
    a = SH.index(name + "() {")
    return SH[a:SH.index("\n}\n", a) + 3]


# поддельный Docker: пишет вызовы в журнал, на inspect отвечает состоянием из окружения
FAKE_DOCKER = r"""#!/bin/bash
echo "docker $*" >>"$DOCKER_LOG"
if [ "$1" = inspect ]; then
  [ -n "${STATE:-}" ] || exit 1
  echo "$STATE|$FINISHED"
fi
exit 0
"""
# поддельный ps: сколько секунд работает dockerd (пусто — dockerd не найден)
FAKE_PS = r"""#!/bin/bash
[ -n "${DOCKERD_UP:-}" ] && echo "  $DOCKERD_UP"
exit 0
"""


def iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".123456789Z"


class AppStartAfterUninstallTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        d = self.tmp.name
        b = os.path.join(d, "bin")
        os.makedirs(b)
        for name, body in (("docker", FAKE_DOCKER), ("ps", FAKE_PS)):
            with open(os.path.join(b, name), "w") as f:
                f.write(body)
            os.chmod(os.path.join(b, name), 0o755)
        os.makedirs(os.path.join(d, "data"))
        self.log = os.path.join(d, "docker.log")
        self.env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "DOCKER_LOG": self.log}

    def run_back(self, policy="always", arg="start", state="exited", finished_ago=600, dockerd_up=100):
        """Запись панели о политике контейнера, вызов app_autostart_back → (вывод, команды docker)."""
        with open(os.path.join(self.tmp.name, "data", "app-autostart.json"), "w") as f:
            f.write('{"amnezia-awg2": "%s"}' % policy)
        open(self.log, "w").close()
        env = {**self.env, "STATE": state, "FINISHED": iso(time.time() - finished_ago) if finished_ago is not None
               else "0001-01-01T00:00:00Z", "DOCKERD_UP": "" if dockerd_up is None else str(dockerd_up)}
        body = sh_fn("down_since_docker_start") + sh_fn("app_autostart_back") \
            + f'app_autostart_back "{self.tmp.name}" {arg}\n'
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", body], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(self.log) as f:
            return r.stdout, [ln for ln in f.read().splitlines() if not ln.startswith("docker inspect")]

    def test_down_since_the_last_docker_start_is_started(self):
        """Остановился до нынешнего запуска Docker (перезагрузка без панели) — запустить, после возврата политики."""
        out, calls = self.run_back(finished_ago=600, dockerd_up=100)
        self.assertEqual(calls, ["docker update --restart=always amnezia-awg2", "docker start amnezia-awg2"])
        self.assertIn("started", out)

    def test_never_started_one_too(self):
        _, calls = self.run_back(state="created", finished_ago=None, dockerd_up=100)
        self.assertIn("docker start amnezia-awg2", calls)

    def test_stopped_in_this_run_of_docker_is_left(self):
        """Остановлен уже при этом запуске Docker (руками или упал) — «always» запустил бы его только при перезапуске Docker."""
        _, calls = self.run_back(finished_ago=10, dockerd_up=100)
        self.assertEqual(calls, ["docker update --restart=always amnezia-awg2"])

    def test_running_one_is_left(self):
        _, calls = self.run_back(state="running", finished_ago=600, dockerd_up=100)
        self.assertNotIn("docker start amnezia-awg2", calls)

    def test_unless_stopped_is_left(self):
        """«unless-stopped»: Docker не запускает остановленный руками, а здесь этого не узнать."""
        _, calls = self.run_back(policy="unless-stopped", finished_ago=600, dockerd_up=100)
        self.assertEqual(calls, ["docker update --restart=unless-stopped amnezia-awg2"])

    def test_rollback_never_starts_it(self):
        """Без «start» (откат: правила потом ставит прежняя панель) — только политика."""
        _, calls = self.run_back(arg="", finished_ago=600, dockerd_up=100)
        self.assertEqual(calls, ["docker update --restart=always amnezia-awg2"])

    def test_no_dockerd_found_nothing_started(self):
        _, calls = self.run_back(finished_ago=600, dockerd_up=None)
        self.assertNotIn("docker start amnezia-awg2", calls)

    def test_installer_passes_start_only_where_no_panel_follows(self):
        """Удаление и режим хоста — со «start», откат ниже 1.26.0 — без."""
        un = sh_fn("uninstall")
        self.assertIn('app_autostart_back "$DIR" start', un)
        host = SH[SH.index('step "Removing the router of the container mode"'):]
        host = host[:host.index("\nfi\n")]
        self.assertIn('app_autostart_back "$DIR" start', host)
        upd = SH[SH.index('if [ "$_update" = 1 ]; then'):SH.index("_args=()")]
        self.assertIn('app_autostart_back "$_target"\n', upd)


if __name__ == "__main__":
    unittest.main()

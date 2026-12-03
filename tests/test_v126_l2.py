"""1.26.0, исправления по проверке Л (этап 2 — «не работает» и «работает хуже») и тесты установщика, обновления,
сервера AWG и копий: по классу на находку, каждый тест падает без своего исправления.
python3 -m unittest tests.test_v126_l2"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)


def read(*path):
    with open(os.path.join(ROOT, *path), encoding="utf-8") as f:
        return f.read()


def sh_fn(text, name):
    """Функция оболочки из install.sh целиком (от `name() {` до первой строки `}`)."""
    a = text.index(name + "() {")
    return text[a:text.index("\n}\n", a) + 3]


@unittest.skipUnless(shutil.which("flock") and shutil.which("bash"), "needs flock and bash")
class InstallerLockTest(unittest.TestCase):
    """Л5.04: два установщика сразу (две консоли, консоль во время обновления из панели) пересоздавали одни и те же
    контейнеры, и оба могли кончиться «Failed to start» без панели. Второй останавливается сразу, до скачивания."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        self.lock = os.path.join(self.d, "install.lock")
        self.sh = read("install.sh")
        self.fn = sh_fn(self.sh, "install_lock")
        self.env = {**os.environ, "AWGR_LOCK": self.lock}
        self.env.pop("AWGR_LOCKED", None)

    def bash(self, body, **kw):
        return subprocess.Popen(["bash", "-uo", "pipefail", "-c", f'INSTALL_LOCK="{self.lock}"\n' + self.fn + body],
                                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kw)

    def wait_lock(self):
        for _ in range(100):
            if os.path.exists(self.lock) and open(self.lock).read().strip():
                return
            time.sleep(0.05)
        self.fail("the first installer did not take the lock")

    def test_second_installer_stops(self):
        first = self.bash('install_lock; echo first; sleep 5; true')
        self.addCleanup(first.kill)
        self.wait_lock()
        second = self.bash('install_lock; echo SECOND-RAN')
        out, err = second.communicate(timeout=30)
        self.assertEqual(second.returncode, 1)
        self.assertNotIn("SECOND-RAN", out)
        self.assertIn("Another AWG Router installer is running", err)
        first.kill()
        first.wait()
        third = self.bash('install_lock; echo THIRD-RAN')           # первый кончился — можно снова
        out, _ = third.communicate(timeout=30)
        self.assertIn("THIRD-RAN", out)

    def test_lock_goes_over_exec(self):
        """Скачавший код установщик делает exec скачанного: тот же процесс держит замок, второй — нет."""
        child = 'INSTALL_LOCK="' + self.lock + '"\n' + self.fn + 'install_lock; echo AFTER-EXEC; sleep 5; true'
        with open(os.path.join(self.d, "child.sh"), "w") as f:
            f.write(child)
        first = self.bash(f'install_lock; exec bash "{self.d}/child.sh"')
        self.addCleanup(first.kill)
        line = first.stdout.readline()
        self.assertEqual(line.strip(), "AFTER-EXEC")
        second = self.bash('install_lock; echo SECOND-RAN')
        out, err = second.communicate(timeout=30)
        self.assertNotIn("SECOND-RAN", out)
        self.assertIn("Another AWG Router installer is running", err)

    def test_descriptor_left_in_a_daemon_does_not_block(self):
        """Без systemd служба, запущенная прошлым установщиком (dockerd), держит унаследованный замок: это не
        установщик — обновление идёт."""
        holder = subprocess.Popen(["flock", self.lock, "sleep", "5"])
        self.addCleanup(holder.kill)
        time.sleep(0.3)
        with open(self.lock, "w") as f:
            f.write("999999\n")                                     # номер давно завершившегося установщика
        r = self.bash('install_lock; echo RAN')
        out, _ = r.communicate(timeout=30)
        self.assertIn("RAN", out)

    def test_taken_before_download(self):
        """Замок — до fetch_code в блоке скачивания и до любых изменений при запуске из папки."""
        a = self.sh.index("# Started from a pipe (curl | bash)")
        block = self.sh[a:self.sh.index("\n}\n", a)]
        self.assertLess(block.index("install_lock"), block.index('fetch_code "$_target"'))
        main = self.sh.index('[ "$(id -u)" = 0 ] || die "Run as root')
        self.assertLess(main, self.sh.index("install_lock\n", main))
        self.assertLess(self.sh.index("install_lock\n", main), self.sh.index('if [ "$KERNEL_ONLY" = 1 ]'))
        self.assertLess(self.sh.index("install_lock\n", main), self.sh.index('if [ "$UNINSTALL" = 1 ]'))


if __name__ == "__main__":
    unittest.main()

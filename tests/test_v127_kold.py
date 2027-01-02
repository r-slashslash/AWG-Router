"""1.27.0, доп. задача владельца 2026-12-21 05:07 — «Установить модуль ядра», а заголовков работающего ядра в репозитории нет. Debian
хранит заголовки только своих нынешних ядер, а сервер перезагружают реже, чем обновляется ядро: ядро не самодельное — оно устарело или
новое уже стоит и ждёт перезагрузки. Установщик различает эти два случая и даёт команду (сам ядро не обновляет и не перезагружает),
панель показывает свой текст и ту же команду. Модуль, ставший на место, — вместе с заголовками вида ядра: DKMS пересоберёт его под
следующее ядро сам. Каждая защита проверена ломкой (скрипт вне репозитория).
python3 -m unittest tests.test_v127_kold"""
import json
import os
import pathlib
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

from app import kernelmod  # noqa: E402

import test_v127_s31c as s31c  # noqa: E402

DEB_OLD = "6.12.74+deb13+1-cloud-amd64"
BASE = "dkms gnupg curl amneziawg-dkms "        # то, что нужно модулю, есть в списках
CMD_CLOUD = "apt-get update && apt-get install -y linux-image-cloud-amd64 linux-headers-cloud-amd64 && reboot"


def write(path, text, mode=0o755):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)


class InstallerTest(unittest.TestCase):
    """Настоящий кусок install.sh (от AWG_SYS до INFO_ONLY) с поддельными uname, apt-cache, dpkg-query, apt-get и папкой /boot."""

    def setUp(self):
        with open(os.path.join(ROOT, "install.sh")) as f:
            sh = f.read()
        self.part = sh[sh.index('AWG_SYS="${AWGR_SYS:-/sys}"'):sh.index('if [ "$INFO_ONLY" = 1 ]')]
        self.tmp = tempfile.mkdtemp()
        self.bin, self.sys, self.boot = (os.path.join(self.tmp, x) for x in ("bin", "sys", "boot"))
        for d in (self.bin, self.sys, self.boot):
            os.makedirs(d)
        self.log = os.path.join(self.tmp, "calls")
        stubs = {
            "systemd-detect-virt": 'echo none',
            "uname": 'case "$1" in -m) echo "${ARCH:-x86_64}";; -r) echo "$KREL";; *) echo Linux;; esac',
            # пакеты в списках apt — AVAIL (через пробел); поставленный модуль — файл dkms
            # какое ядро даёт сейчас мета-пакет вида — GIVES: «вид=ядро»; не названо — следующее в ветке работающего
            "apt-cache": 'if [ "$1" = depends ]; then k="${2#linux-image-}"; for x in ${GIVES:-}; do [ "${x%%=*}" = "$k" ] && '
                         '{ [ -z "${x#*=}" ] || printf "%s\\n  Depends: linux-image-%s\\n  Depends: firmware\\n" "$2" "${x#*=}"; exit 0; }; done; '
                         'IFS=.- read -r a b _ <<<"$KREL"; printf "%s\\n  Depends: linux-image-%s\\n" "$2" "$a.$b.999-$k"; exit 0; fi; '
                         '[ "$1" = show ] || exit 0; [[ " $AVAIL " == *" ${@: -1} "* ]] && { echo "Package: ${@: -1}"; exit 0; }; exit 100',
            # EMPTY — пакет в списках есть, а поставить его нельзя: просит тот, которого там нет
            "apt-get": 'echo "apt-get $*" >> "$LOG"; [ "$1" = install ] && for a in "${@:2}"; do case "$a" in -*|*=*) ;; '
                       '*) [[ " $AVAIL " == *" $a "* && " ${EMPTY:-} " != *" $a "* ]] || exit 100;; esac; done; '
                       '[[ "$*" == *"install -y -qq amneziawg-dkms"* ]] && touch "$AWGR_SYS/dkms"; '
                       '[[ "$*" == "install -y -qq linux-headers-cloud-amd64 "* ]] && [ -n "${HEAD_RC:-}" ] && exit "$HEAD_RC"; exit 0',
            # поставленные пакеты — INSTALLED: «имя» или «имя:состояние» (rc — убран, остались настройки); «имя=ядро» — мета-пакет, который тянет это ядро
            "dpkg-query": 'pat="${@: -1}"; for x in $INSTALLED; do d=""; [[ "$x" == *=* ]] && { d="linux-image-${x#*=} (= 1), firmware"; x="${x%%=*}"; }; '
                          'n="${x%%:*}"; s=ii; [[ "$x" == *:* ]] && s="${x#*:}"; '
                          '[[ "$n" == $pat ]] || continue; if [[ "$*" == *Package* ]]; then echo "$s  $n $d"; else printf "%s " "$s"; fi; done',
            "add-apt-repository": 'echo "add-apt-repository $*" >> "$LOG"',
            "modprobe": 'echo "modprobe $*" >> "$LOG"; mkdir -p "$AWGR_SYS/module/amneziawg"; echo 3.1.20260812 > "$AWGR_SYS/module/amneziawg/version"',
            "rmmod": 'echo "rmmod $*" >> "$LOG"',
            "modinfo": '[ -f "$AWGR_SYS/dkms" ] && echo 3.1.20260812 || exit 1',
            "sysctl": 'case "$1" in -n) echo 10;; *) echo "sysctl $*" >> "$LOG";; esac',
            "sleep": 'echo "sleep $*" >> "$LOG"',
            # недоделанную установку пакетов доделывает dpkg (Я8а.34) — не настоящий: тесты идут от root. Перезагрузка — тоже запись в
            # журнал: без этого «установщик не перезагружает» было зелёным и с вписанным reboot (Я13б.09)
            "dpkg": 'echo "dpkg $*" >> "$LOG"', "reboot": 'echo "reboot $*" >> "$LOG"', "shutdown": 'echo "shutdown reboot $*" >> "$LOG"',
            "systemctl": 'echo "systemctl $*" >> "$LOG"',
        }
        for name, body in stubs.items():
            write(os.path.join(self.bin, name), "#!/bin/bash\n" + body + "\n")

    def run_sh(self, krel=DEB_OLD, avail="", installed="", boot=(), os_id="debian", ver="13", why="1", **env):
        for k in boot:
            write(os.path.join(self.boot, f"vmlinuz-{k}"), "", 0o644)
        osr = os.path.join(self.tmp, "os-release")
        write(osr, f'ID={os_id}\nVERSION_ID="{ver}"\n', 0o644)
        script = ("set -uo pipefail\nstep() { echo \"STEP $1\"; }; ok() { echo \"OK $1\"; }; warn() { echo \"WARN $1\"; }\n"
                  "die() { echo \"DIE $1\"; exit 1; }\nask() { REPLY=\"$2\"; }\n" + self.part +
                  "\namnezia_ppa_debian() { echo PPA >> \"$LOG\"; }\ninstall_kernel\n")
        e = {"PATH": self.bin + ":/usr/bin:/bin", "AWGR_SYS": self.sys, "AWGR_OS_RELEASE": osr, "LOG": self.log, "AWGR_BOOT": self.boot,
             "AWGR_MODLOAD": os.path.join(self.tmp, "ml", "a.conf"), "AWGR_MODBLOCK": os.path.join(self.tmp, "mb", "b.conf"),
             "AWGR_PANIC_CONF": os.path.join(self.tmp, "pc", "p.conf"), "AWGR_APT_SRC": os.path.join(self.tmp, "src"),
             "KREL": krel, "AVAIL": avail, "INSTALLED": installed, "AWGR_YES": "y", "AWGR_WHY": why, **env}
        p = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=e, timeout=30)
        calls = pathlib.Path(self.log).read_text() if os.path.exists(self.log) else ""
        return p.returncode, p.stdout, calls

    # ------------------------------------------------------------------ ядро устарело
    def test_outdated_debian_cloud(self):
        """Облачный образ Debian 13: ядро старее репозитория, вид — из поставленного мета-пакета."""
        rc, out, calls = self.run_sh(avail="linux-image-cloud-amd64 linux-headers-cloud-amd64 dkms",
                                     installed=f"linux-image-{DEB_OLD} linux-image-cloud-amd64")
        self.assertEqual(rc, 1)
        self.assertIn(f"why=old {CMD_CLOUD}\nDIE Kernel {DEB_OLD} is outdated: its headers are no longer in the repository. Update the "
                      f"kernel and reboot ({CMD_CLOUD}), then install the module again. The AWG server keeps using amneziawg-go.", out)
        self.assertNotIn("custom kernel", out)
        self.assertNotIn("install -y -qq linux-headers", calls)          # ничего не ставит
        self.assertNotIn("reboot", calls)

    def test_outdated_kind_from_the_name(self):
        """Мета-пакета нет (его убрали) — вид из имени ядра: после «+debNN[+N]-»."""
        for krel, kind in ((DEB_OLD, "cloud-amd64"), ("6.12.74+deb13-amd64", "amd64"), ("6.12.74+deb13+1-arm64", "arm64")):
            with self.subTest(krel):
                rc, out, _ = self.run_sh(krel=krel, avail=f"linux-image-{kind} linux-headers-{kind}", installed=f"linux-image-{krel}")
                self.assertEqual(rc, 1)
                self.assertIn(f"why=old apt-get update && apt-get install -y linux-image-{kind} linux-headers-{kind} && reboot\n", out)

    def test_outdated_debian12_name(self):
        """Debian 12 зовёт ядро иначе (6.1.0-28-cloud-amd64): вид — всё после номера сборки, а не последнее слово."""
        rc, out, _ = self.run_sh(krel="6.1.0-28-cloud-amd64", ver="12", avail="linux-image-cloud-amd64 linux-headers-cloud-amd64 "
                                 "linux-image-amd64 linux-headers-amd64")
        self.assertEqual(rc, 1)
        self.assertIn("linux-image-cloud-amd64 linux-headers-cloud-amd64 && reboot", out)

    def test_outdated_ubuntu(self):
        """Ubuntu: вид — после последнего «-» (generic, aws); поставленный мета-пакет — первым."""
        for krel, kind in (("6.8.0-45-generic", "generic"), ("6.8.0-1015-aws", "aws")):
            with self.subTest(krel):
                rc, out, _ = self.run_sh(krel=krel, os_id="ubuntu", ver="24.04", avail=f"linux-image-{kind} linux-headers-{kind}")
                self.assertEqual(rc, 1)
                self.assertIn(f"why=old apt-get update && apt-get install -y linux-image-{kind} linux-headers-{kind} && reboot\n", out)
        rc, out, _ = self.run_sh(krel="6.8.0-45-generic", os_id="ubuntu", ver="22.04", installed="linux-image-generic-hwe-22.04",
                                 avail="linux-image-generic-hwe-22.04 linux-headers-generic-hwe-22.04 linux-image-generic linux-headers-generic")
        self.assertIn("linux-image-generic-hwe-22.04 linux-headers-generic-hwe-22.04 && reboot", out)

    def test_meta_package_needs_both_in_the_lists(self):
        """Мета-пакет без заголовков своего вида (linux-image-extra-virtual), убранный (rc) и само ядро по номеру — не вид."""
        rc, out, _ = self.run_sh(installed=f"linux-image-{DEB_OLD} linux-image-extra-virtual linux-image-amd64:rc linux-image-cloud-amd64",
                                 avail="linux-image-extra-virtual linux-image-amd64 linux-headers-amd64 "
                                       "linux-image-cloud-amd64 linux-headers-cloud-amd64")
        self.assertEqual(rc, 1)
        self.assertIn(f"why=old {CMD_CLOUD}\n", out)

    def test_a_kernel_is_not_a_kind(self):
        """Поставленный пакет одного ядра (с номером) — не вид, даже если он и его заголовки есть в списках: команда — мета-пакетом."""
        new = "6.12.122+deb13-cloud-amd64"
        rc, out, _ = self.run_sh(installed=f"linux-image-{DEB_OLD} linux-image-{new} linux-image-cloud-amd64",
                                 avail=f"linux-image-{new} linux-headers-{new} linux-image-cloud-amd64 linux-headers-cloud-amd64")
        self.assertEqual(rc, 1)
        self.assertIn(f"why=old {CMD_CLOUD}\n", out)

    def test_custom_kernel_as_before(self):
        """Ни нового в /boot, ни такого вида в списках — как раньше: «a custom kernel?»."""
        for krel in ("6.9.1-mykernel", "6.12.74+deb13+1-cloud-amd64"):
            with self.subTest(krel):
                rc, out, _ = self.run_sh(krel=krel, avail="dkms")
                self.assertEqual(rc, 1)
                self.assertIn(f"DIE Could not install the kernel headers for {krel} (a custom kernel?)", out)
                self.assertNotIn("why=", out)

    def test_odd_names_give_no_command(self):
        """Имя пакета в команде — только [a-z0-9.+-]: странное имя ядра команды не даёт."""
        for krel in ("6.1.0-1-amd64;reboot", "6.8.0-45-Generic", "6.8.0-45-gen eric"):
            with self.subTest(krel):
                rc, out, _ = self.run_sh(krel=krel, os_id="ubuntu", ver="24.04",
                                         avail="linux-image-amd64;reboot linux-headers-amd64;reboot linux-image-Generic linux-headers-Generic "
                                               "linux-image-eric linux-headers-eric")
                self.assertEqual(rc, 1)
                self.assertNotIn("why=old", out)

    # ------------------------------------------------------------------ в списках ядро не новее работающего (Щ3.01)
    def advice(self, krel, lists, gives="", installed="", os_id="debian", ver="12", empty=""):
        """Вид в команде установщика; None — команды нет, прежнее «заголовков этого ядра нет»."""
        avail = " ".join(f"linux-image-{k} linux-headers-{k}" for k in lists.split())
        rc, out, _ = self.run_sh(krel=krel, os_id=os_id, ver=ver, avail=avail, installed=installed, GIVES=gives, EMPTY=empty)
        self.assertEqual(rc, 1)
        if "why=" not in out:
            self.assertIn(f"Could not install the kernel headers for {krel}", out)
            return None
        cmd = out[out.index("why=old "):].split("\n")[0]
        self.assertTrue(kernelmod.WHY_OLD.match(cmd), cmd)                  # и панель эту команду покажет
        return cmd.split("linux-image-")[1].split()[0]

    def test_no_advice_when_the_reboot_would_bring_it_back(self):
        """Настоящие репозитории 2026-12-22: команда ставила ядро старее работающего, и после перезагрузки ответ был тем же — по кругу."""
        amd = "amd64=6.1.0-59-amd64 cloud-amd64=6.1.0-59-cloud-amd64"
        for krel, installed in (("6.12.41+deb12-amd64", "linux-image-amd64"), ("6.12.9+bpo-cloud-amd64", "linux-image-cloud-amd64"),
                                ("6.12.9+bpo-cloud-amd64", "")):
            self.assertIsNone(self.advice(krel, "amd64 cloud-amd64", amd, installed), krel)
        self.assertIsNone(self.advice("7.1.3+deb13-amd64", "amd64", "amd64=6.12.122+deb13-amd64", "linux-image-amd64", ver="13"))
        self.assertIsNone(self.advice("6.12.122+deb13-amd64", "amd64", "amd64=6.12.122+deb13-amd64", "linux-image-amd64", ver="13"))  # то же самое
        self.assertIsNone(self.advice("6.8.0-45-generic", "generic", "generic=5.15.0-161-generic", os_id="ubuntu", ver="22.04"))
        self.assertIsNone(self.advice("6.12.41+deb12-amd64", "amd64", "amd64="))         # какое ядро он даёт, не узнать

    def test_the_kind_of_its_own_branch(self):
        """Ядро 6.12 даёт сам Debian 12 — своим мета-пакетом, вид с цифры: он и нужен, а не основной 6.1 рядом."""
        gives = "amd64=6.1.0-59-amd64 6.12-amd64=6.12.113+deb12-amd64"
        for installed in ("linux-image-amd64=6.1.0-41-amd64 linux-image-6.12-amd64=6.12.41+deb12-amd64", "linux-image-6.12-amd64", "linux-image-amd64", ""):
            self.assertEqual(self.advice("6.12.41+deb12-amd64", "amd64 6.12-amd64", gives, installed), "6.12-amd64", installed)

    def test_only_what_apt_can_install(self):
        """Настоящие списки Debian 12 2026-12-22: linux-headers-6.12-cloud-amd64 просит заголовки, которых в них нет, — команда кончалась
        отказом apt. Дальше по списку — вид, который ставится; нет такого — команды нет."""
        krel, empty = "6.12.113+deb12-cloud-amd64", "linux-headers-6.12-cloud-amd64"
        gives = "cloud-amd64=6.1.0-59-cloud-amd64 6.12-cloud-amd64=6.12.121+deb12-cloud-amd64"
        self.assertIsNone(self.advice(krel, "cloud-amd64 6.12-cloud-amd64", gives, "linux-image-cloud-amd64 linux-image-6.12-cloud-amd64", empty=empty))
        gives = "cloud-amd64=6.18.5+deb13-cloud-amd64 6.12-cloud-amd64=6.12.121+deb12-cloud-amd64"
        self.assertEqual(self.advice(krel, "cloud-amd64 6.12-cloud-amd64", gives, empty=empty), "cloud-amd64")

    def test_backports_kind_from_the_name(self):
        """Ядро из backports: «+bpo» — не часть вида, облачное остаётся облачным."""
        gives = "amd64=6.12.90+bpo-amd64 cloud-amd64=6.12.90+bpo-cloud-amd64"
        self.assertEqual(self.advice("6.12.9+bpo-cloud-amd64", "amd64 cloud-amd64", gives), "cloud-amd64")
        self.assertEqual(self.advice("6.12.9+bpo-amd64", "amd64 cloud-amd64", gives), "amd64")

    def test_ubuntu_hwe(self):
        gives = "generic=6.8.0-155-generic generic-hwe-24.04=6.17.0-14-generic"
        ask = lambda krel, inst: self.advice(krel, "generic generic-hwe-24.04", gives, inst, "ubuntu", "24.04")  # noqa: E731
        two = "linux-image-generic=6.8.0-155-generic linux-image-generic-hwe-24.04=6.11.0-19-generic"
        self.assertEqual(ask("6.11.0-19-generic", two), "generic-hwe-24.04")          # работает ядро второго мета-пакета
        self.assertEqual(ask("6.11.0-19-generic", ""), "generic-hwe-24.04")           # мета-пакета нет: новая ветка этой системы
        self.assertEqual(ask("6.8.0-45-generic", ""), "generic")                      # основная ветка — в ней и остаться
        self.assertEqual(ask("6.8.0-45-generic", "linux-image-generic=6.8.0-45-generic"), "generic")

    def test_headers_of_the_running_branch(self):
        """Модуль встал: заголовки — вида работающего ядра, иначе следующее обновление 6.12 модуль не пересобрало бы; чужой ветки — никакие."""
        krel, gives = "6.12.41+deb12-amd64", "amd64=6.1.0-59-amd64 6.12-amd64=6.12.113+deb12-amd64"
        both = "linux-image-amd64 linux-headers-amd64 linux-image-6.12-amd64 linux-headers-6.12-amd64 "
        rc, out, calls = self.run_sh(krel=krel, avail=BASE + f"linux-headers-{krel} " + both, installed="linux-image-amd64", GIVES=gives)
        self.assertEqual(rc, 0, out)
        self.assertIn("install -y -qq linux-headers-6.12-amd64 ", calls)
        self.assertNotIn("linux-headers-amd64", calls)
        os.remove(self.log)
        __import__("shutil").rmtree(self.sys)
        os.makedirs(self.sys)
        rc, out, calls = self.run_sh(krel=krel, avail=BASE + f"linux-headers-{krel} linux-image-amd64 linux-headers-amd64", installed="linux-image-amd64",
                                     GIVES=gives)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("linux-headers-amd64", calls)

    def test_headers_of_the_kind_that_brought_the_kernel(self):
        """Два мета-пакета Ubuntu, работает ядро второго, а репозиторий ушёл на новую ветку: заголовки — второго, чьё ядро работает."""
        krel, lists = "6.11.0-19-generic", "generic generic-hwe-24.04"
        rc, out, calls = self.run_sh(krel=krel, os_id="ubuntu", ver="24.04", GIVES="generic=6.8.0-155-generic generic-hwe-24.04=6.17.0-14-generic",
                                     avail=BASE + f"software-properties-common python3-launchpadlib linux-headers-{krel} " + " ".join(f"linux-image-{k} linux-headers-{k}" for k in lists.split()),
                                     installed=f"linux-image-generic=6.8.0-155-generic linux-image-generic-hwe-24.04={krel}")
        self.assertEqual(rc, 0, out)
        self.assertIn("linux-headers-generic-hwe-24.04", calls)
        self.assertNotIn("linux-headers-generic ", calls)

    # ------------------------------------------------------------------ новое ядро ждёт перезагрузки
    def test_newer_kernel_waits_for_a_reboot(self):
        new = "6.12.122+deb13-cloud-amd64"
        rc, out, calls = self.run_sh(boot=(DEB_OLD, new, "6.12.41+deb13-cloud-amd64"),
                                     avail="linux-image-cloud-amd64 linux-headers-cloud-amd64", installed="linux-image-cloud-amd64")
        self.assertEqual(rc, 1)
        self.assertIn(f"why=reboot\nDIE A newer kernel ({new}) is installed and waits for a reboot: reboot the server, then install the "
                      "module again. The AWG server keeps using amneziawg-go.", out)
        self.assertNotIn("reboot", calls)

    def test_newer_in_the_versions_order(self):
        """6.12.122 новее 6.12.74 (по номерам, а не по буквам); старое и то же самое ядро в /boot — не «ждёт»."""
        rc, out, _ = self.run_sh(krel="6.12.122+deb13-cloud-amd64", boot=(DEB_OLD, "6.12.122+deb13-cloud-amd64"),
                                 avail="linux-image-cloud-amd64 linux-headers-cloud-amd64")
        self.assertIn("why=old", out)
        rc, out, _ = self.run_sh(krel="6.8.0-45-generic", os_id="ubuntu", ver="24.04", boot=("6.8.0-9-generic", "6.8.0-100-generic"),
                                 avail="linux-image-generic linux-headers-generic")
        self.assertIn("why=reboot", out)
        self.assertIn("(6.8.0-100-generic)", out)

    def test_other_kind_in_boot_is_not_waiting(self):
        """В /boot новое ядро другого вида (amd64 рядом с cloud-amd64) — перезагрузка его не даст: это не «ждёт»."""
        rc, out, _ = self.run_sh(boot=(DEB_OLD, "6.12.122+deb13-amd64"), avail="linux-image-cloud-amd64 linux-headers-cloud-amd64")
        self.assertEqual(rc, 1)
        self.assertNotIn("why=reboot", out)
        self.assertIn("why=old", out)

    # ------------------------------------------------------------------ как раньше и мягко
    def test_headers_present_go_on(self):
        rc, out, calls = self.run_sh(boot=(DEB_OLD, "6.12.122+deb13-cloud-amd64"),
                                     avail=BASE + f"linux-headers-{DEB_OLD} linux-image-cloud-amd64 linux-headers-cloud-amd64")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("why=", out)
        self.assertIn("OK Kernel module loaded: version 3.1.20260812", out)

    def test_soft_during_an_install(self):
        """При установке панели — предупреждение, установка идёт дальше; без AWGR_WHY (по SSH) служебной строки нет."""
        rc, out, _ = self.run_sh(avail="linux-image-cloud-amd64 linux-headers-cloud-amd64", why="0", KERNEL_SOFT="1")
        self.assertEqual(rc, 1)
        self.assertIn(f"WARN Kernel {DEB_OLD} is outdated", out)
        self.assertNotIn("DIE", out)
        self.assertNotIn("why=", out)

    # ------------------------------------------------------------------ заголовки вида ядра вместе с модулем
    def test_kind_headers_come_with_the_module(self):
        rc, out, calls = self.run_sh(avail=BASE + f"linux-headers-{DEB_OLD} linux-image-cloud-amd64 linux-headers-cloud-amd64",
                                     installed="linux-image-cloud-amd64")
        self.assertEqual(rc, 0, out)
        lines = calls.splitlines()
        build = next(i for i, x in enumerate(lines) if "install -y -qq amneziawg-dkms" in x)
        meta = next(i for i, x in enumerate(lines) if "install -y -qq linux-headers-cloud-amd64" in x)
        self.assertGreater(meta, build)                                   # после модуля: его сборку они не задерживают и не валят
        # пакет модуля, который уже стоит (модуль пропал с обновлением ядра), собирается заново под работающее ядро, а не «уже есть»
        self.assertIn("--reinstall", lines[build])
        self.assertNotIn("linux-headers-amd64", calls)

    def test_kind_headers_not_twice_and_never_fatal(self):
        avail = BASE + f"linux-headers-{DEB_OLD} linux-image-cloud-amd64 linux-headers-cloud-amd64"
        rc, out, calls = self.run_sh(avail=avail, installed="linux-image-cloud-amd64 linux-headers-cloud-amd64")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("install -y -qq linux-headers-cloud-amd64", calls)
        os.remove(self.log)
        __import__("shutil").rmtree(self.sys)                              # модуля снова нет
        os.makedirs(self.sys)
        rc, out, calls = self.run_sh(avail=avail, installed="linux-image-cloud-amd64", HEAD_RC="100")
        self.assertEqual(rc, 0, out)
        self.assertIn("install -y -qq linux-headers-cloud-amd64", calls)
        self.assertIn("OK Kernel module loaded", out)
        self.assertNotIn("WARN", out)


class PanelTest(unittest.TestCase):
    """kernelmod: why и cmd из журнала установки, служебные строки спрятаны."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        p = (mock.patch.object(kernelmod, "LOG", os.path.join(self.d, "kernel.log")),
             mock.patch.object(kernelmod, "STATE", os.path.join(self.d, "engine.json")))
        for x in p:
            x.start()
            self.addCleanup(x.stop)
        kernelmod.update(job={"started": time.time()})

    def log(self, *lines):
        with open(kernelmod.LOG, "w") as f:
            f.write("Kernel module from the panel\n\n▸ AmneziaWG kernel module\n" + "".join(x + "\n" for x in lines))

    def test_old(self):
        self.log(f"why=old {CMD_CLOUD}", "", f"✗ Kernel {DEB_OLD} is outdated: …", "exit=1")
        st = kernelmod.status()
        self.assertEqual((st["state"], st["why"], st["cmd"]), ("failed", "old", CMD_CLOUD))
        lines = kernelmod.log_lines()
        self.assertFalse([x for x in lines if x.startswith(("why=", "exit="))])
        self.assertIn(f"✗ Kernel {DEB_OLD} is outdated: …", lines)

    def test_reboot(self):
        self.log("why=reboot", "✗ A newer kernel (6.12.122+deb13-cloud-amd64) is installed …", "exit=1")
        st = kernelmod.status()
        self.assertEqual((st["why"], st["cmd"]), ("reboot", "reboot"))

    def test_only_a_known_command(self):
        """Команду видит человек и копирует в SSH: только такого вида, иначе — без причины (общий текст отказа)."""
        for bad in ("why=old rm -rf /", "why=old apt-get update && apt-get install -y linux-image-a linux-headers-b && reboot",
                    "why=old apt-get update && apt-get install -y linux-image-$(id) linux-headers-$(id) && reboot", "why=maybe"):
            with self.subTest(bad):
                self.log(bad, "exit=1")
                st = kernelmod.status()
                self.assertEqual(st["state"], "failed")
                self.assertNotIn("why", st)

    def test_why_only_with_a_failure(self):
        self.log("why=reboot", "exit=0")
        self.assertNotIn("why", kernelmod.status())
        self.log("why=reboot")                                           # ещё идёт
        self.assertEqual(kernelmod.status()["state"], "running")
        self.assertNotIn("why", kernelmod.status())

    def test_the_button_asks_for_the_reason(self):
        with mock.patch.object(kernelmod.selfupdate, "host_dir", return_value="/opt/awg-router"), \
                mock.patch.object(kernelmod, "fit", return_value={"ok": True, "why": None}), \
                mock.patch.object(kernelmod.config, "DRY_RUN", False), \
                mock.patch.object(kernelmod.selfupdate, "_host") as host:
            kernelmod.update(job=None)
            host.side_effect = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1 if "is-active" in cmd else 0, "", "")
            kernelmod.start()
        script = next(c[0][0][-1] for c in host.call_args_list if c[0][0][0] == "systemd-run")
        self.assertIn("AWGR_YES=y AWGR_WHY=1 bash", script)


class TabTest(unittest.TestCase):
    """Вкладка «Сервер» → «Движок AmneziaWG»: свой текст, команда и «Скопировать» вместо общего «не установился»."""

    def draw(self, job, lang="ru"):
        exe = __import__("shutil").which("node")
        if not exe:
            self.skipTest("нет node")
        src = s31c.js("i18n.js", "js/core.js", "js/server.js")
        for a, c in (("const $ =", "let $ ="), ("const $$ =", "let $$ =")):
            src = src.replace(a, c, 1)
        src = s31c.STUBS + src + f"""
LANG = {json.dumps(lang)};
S = {{ awg_engine: {{ fit: true, install: {json.dumps(job)}, module: {{}} }} }};
engJob = {json.dumps(job)};
$ = () => ({{ onclick: null }});
$$ = () => [];
let copied = null;
function copyText(x) {{ copied = x; }}
const html = engInstallHtml(S.awg_engine, {{}});
engWhyCopy();
process.stdout.write(JSON.stringify({{ html, copied }}));
"""
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
            f.write(src)
        try:
            r = subprocess.run([exe, f.name], capture_output=True, text=True, timeout=30)
        finally:
            os.unlink(f.name)
        self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        return json.loads(r.stdout)

    def test_old(self):
        for lang in ("ru", "en", "zh", "fa"):
            with self.subTest(lang):
                out = self.draw({"state": "failed", "why": "old", "cmd": CMD_CLOUD + " <b>"}, lang)
                self.assertIn('<pre class="code" dir="ltr">' + CMD_CLOUD.replace("&", "&amp;") + " &lt;b&gt;</pre>", out["html"])
                self.assertIn('id="eng-why-copy"', out["html"])
                self.assertEqual(out["copied"], CMD_CLOUD + " <b>")
        self.assertIn("ядро сервера устарело", self.draw({"state": "failed", "why": "old", "cmd": "x"})["html"])
        self.assertNotIn("остаётся на amneziawg-go", self.draw({"state": "failed", "why": "old", "cmd": "x"})["html"])

    def test_reboot(self):
        out = self.draw({"state": "failed", "why": "reboot", "cmd": "reboot"})
        self.assertIn("ждёт перезагрузки", out["html"])
        self.assertIn('<pre class="code" dir="ltr">reboot</pre>', out["html"])

    def test_plain_failure_as_before(self):
        for job in ({"state": "failed"}, {"state": "failed", "why": "other", "cmd": "x"}, {"state": "failed", "why": "old"}):
            with self.subTest(job):
                out = self.draw(job)
                self.assertIn("Модуль не установился — сервер остаётся на amneziawg-go.", out["html"])
                self.assertNotIn("eng-why-copy", out["html"])


if __name__ == "__main__":
    unittest.main()

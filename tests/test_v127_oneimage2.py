"""1.27.0, этап 2.5, часть 3: один образ на всё — установщик и выпуск. Что нельзя сломать:
- одно скачивание (образ панели по IMAGES, иначе одна сборка на месте); маршрутизатор, вход WireGuard и свой контейнер
  AmneziaWG — тот же образ под своими именами (`awg-router-net`, `amnezia-awg2`); имя `amnezia-awg2` — только когда делается
  свой контейнер (приложение AmneziaVPN так называет свой образ и делает из него свой контейнер заново);
- свой контейнер установщика называет свою точку входа и выключает проверку здоровья (у образа точка входа — панель: без
  этого контейнер сервера запустил бы панель — клиенты без VPN);
- образ удаляется по Id с -f только когда им не пользуется ни один контейнер (по Id -f снимает все имена — и у сохранённого
  своего контейнера); при удалении панели с сохранённым своим контейнером уходит только имя панели;
- после обновления прежний образ уходит, когда его не держит ничего, кроме того, что панель сделает заново сама (входы
  WireGuard и SOCKS5 — по Id, не по имени: вход, который панель уже сделала заново, остаётся); выключенный свой контейнер
  держит прежний образ — тогда образ остаётся;
- откат на выпуск до 1.27.0 скачивает его два образа по его IMAGES (у 1.27.0 и позже — одна строка);
- выпуск: одна сборка (amd64 и arm64), IMAGES одной строкой, подпись и список состава одного образа; второго Dockerfile нет,
  Dependabot смотрит каталоги, где Dockerfile есть.
Поддельный Docker с памятью (tests/fake_docker_p5.py, ключ "images") решает, что снять и что оставить, как настоящий Docker
(один Id — несколько имён, отпечатки, `rm` по имени и по Id, с -f и без, `ancestor`): иначе тест был бы зелёным вслепую.
Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
FAKE = os.path.join(HERE, "fake_docker_p5.py")

with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as _f:
    SH = _f.read()

NEW = "ghcr.io/r-slashslash/awg-router@sha256:" + "a" * 64          # образ этой версии по IMAGES
OLD_PANEL = "ghcr.io/r-slashslash/awg-router@sha256:" + "b" * 64    # 1.26.0: образ панели
OLD_SERVER = "ghcr.io/r-slashslash/awg-router@sha256:" + "c" * 64   # 1.26.0: образ сервера (server-1.26.0)
PREV = "ghcr.io/r-slashslash/awg-router@sha256:" + "d" * 64         # прежняя версия с одним образом


def read(*p) -> str:
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


def sh_fn(name):
    """Функция оболочки из install.sh целиком: однострочная — её строка, иначе до первой строки `}`."""
    a = SH.index(name + "() {")
    line_end = SH.index("\n", a)
    if SH[a:line_end].rstrip().endswith("}"):
        return SH[a:line_end + 1]
    return SH[a:SH.index("\n}\n", a) + 3]


def commands(text, word):
    """Команды оболочки, начинающиеся с word, с продолжениями строк «\\» — одной строкой."""
    out = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i]
        if re.match(rf"\s*(?:if\s+!?\s*)?{re.escape(word)}\b", ln) or f" {word} " in ln and ln.lstrip().startswith(word):
            cmd = ln
            while cmd.rstrip().endswith("\\") and i + 1 < len(lines):
                i += 1
                cmd = cmd.rstrip()[:-1] + " " + lines[i].strip()
            out.append(cmd.strip())
        i += 1
    return out


IMG_FNS = ("image_ref", "docker_arch", "pull_image", "build_image", "no_ready_image", "last_line", "with_spinner",
           "panel_image", "server_image", "our_container", "saved_port", "dns_nets_of", "app_left", "dns_nets_all", "awg_up", "own_log", "own_why", "link_input_ip",
           "router_up", "run_server_container", "refresh_off_server", "refresh_own_server", "old_inputs", "old_image_gone", "image_gone",
           "panel_image_gone", "own_session", "old_images_mark", "listed_images_gone", "image_ids", "nameless_images",
           "build_leftovers")


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class Shell(unittest.TestCase):
    """Куски install.sh с поддельным docker, который помнит контейнеры и образы."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        fakes = {"docker": f'exec "{sys.executable}" "{FAKE}" "$@"', "sleep": "exit 0",
                 "df": 'echo "Filesystem 1M-blocks Used Available Capacity Mounted"; echo "/dev/x 100000 1 ${FREE_MB:-50000} 1% /"'}
        for n, body in fakes.items():
            with open(os.path.join(self.bin, n), "w") as f:
                f.write("#!/bin/bash\n" + body + "\n")
            os.chmod(os.path.join(self.bin, n), 0o755)
        self.data = os.path.join(self.tmp, "data")
        os.makedirs(self.data)
        self.srv = os.path.join(self.tmp, "awg-server", "data")
        os.makedirs(self.srv)
        with open(os.path.join(self.srv, "awg0.conf"), "w") as f:
            f.write("[Interface]\nListenPort = 41234\n")
        self.state = os.path.join(self.tmp, "state.json")
        self.log = os.path.join(self.tmp, "docker.log")
        self.env = {"PATH": f"{self.bin}:/usr/bin:/bin", "DOCKER_LOG": self.log, "FAKE_STATE": self.state,
                    "HOME": self.tmp}

    # состояние Docker: образы {Id: имена} и контейнеры
    def set_state(self, images, containers):
        imgs = {}
        for key, refs in images.items():
            imgs["sha256:" + key * 64] = {"refs": sorted(refs), "arch": "amd64"}
        with open(self.state, "w") as f:
            json.dump({"images": imgs, "containers": containers}, f)

    def get_state(self):
        with open(self.state) as f:
            return json.load(f)

    def images(self, text):
        with open(os.path.join(self.tmp, "IMAGES"), "w") as f:
            f.write(text)

    @staticmethod
    def norm(ref):
        return ref if "@" in ref or ref.startswith("sha256:") or ":" in ref.rsplit("/", 1)[-1] else ref + ":latest"

    def refs_of(self, ref):
        """Имена образа, у которого есть имя ref (или Id), — или None, если образа нет."""
        ref = self.norm(ref)
        st = self.get_state()["images"]
        for i, v in st.items():
            if ref == i or ref in v["refs"]:
                return set(v["refs"])
        return None

    def id_of(self, ref):
        ref = self.norm(ref)
        st = self.get_state()["images"]
        return next((i for i, v in st.items() if ref == i or ref in v["refs"]), None)

    def run_sh(self, body, **env):
        open(self.log, "w").close()
        head = (f'DIR="{self.tmp}"; SRV_DATA="{self.srv}"; SRV_NAME=amnezia-awg2; ROUTER=awg-router-net; NAME=awg-router\n'
                'IMAGE=awg-router:latest; LINK_NET=awgr-link; LOG="$DIR/data/build.log"\n'
                'AWG_MODE=container; INSTALL_AWG=""; MOVE_FROM=""\n'
                'warn() { echo "WARN $1"; }; die() { echo "DIE $1"; exit 1; }; step() { echo "STEP $1"; }\n'
                'ok() { echo "OK $1"; }; buildx_ver() { :; }\n' + "".join(sh_fn(n) for n in IMG_FNS))
        r = subprocess.run(["bash", "-uo", "pipefail", "-c", head + body], env={**self.env, **env},
                           capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        with open(self.log) as f:
            return r, f.read().splitlines()


def own(image, status="running", **kw):
    return {"status": status, "policy": "always", "image": "sha256:" + image * 64, "ports": {"41234/udp": "41234"},
            "nets": ["bridge"], **kw}


# ====================================================================== обновление: одно скачивание, имена одного образа
class UpdateTest(Shell):
    UPDATE = ('OLD_IMAGE_ID="$(docker image inspect -f \'{{.Id}}\' "$IMAGE" 2>/dev/null || true)"\nold_images_mark\n'
              'panel_image\nserver_image\nAMN=amnezia-awg2\nrefresh_own_server\n'
              # docker compose up --force-recreate: панель — на новом образе
              'python3 - "$FAKE_STATE" <<\'EOF\'\n'
              'import json, sys\n'
              's = json.load(open(sys.argv[1]))\n'
              'new = next(i for i, v in s["images"].items() if "awg-router:latest" in v["refs"])\n'
              's["containers"]["awg-router"]["image"] = new\n'
              'json.dump(s, open(sys.argv[1], "w"))\n'
              'EOF\n'
              'old_image_gone\necho "DONE"\n')

    def test_from_1260_two_images_to_one(self):
        """Обновление с 1.26.0 (два образа): одно скачивание; все три имени — у одного Id; свой контейнер — на нём со своей
        точкой входа; оба прежних образа ушли."""
        self.set_state({"b": [OLD_PANEL, "awg-router:latest"], "c": [OLD_SERVER, "amnezia-awg2:latest"]},
                       {"awg-router": {"status": "running", "image": "sha256:" + "b" * 64},
                        "amnezia-awg2": own("c", mounts=[self.srv])})
        self.images(f"PANEL_IMAGE={NEW}\n")
        r, log = self.run_sh(self.UPDATE)
        self.assertIn("DONE", r.stdout, r.stdout + r.stderr)
        self.assertEqual([x for x in log if x.startswith("docker pull")], [f"docker pull {NEW}"])
        self.assertFalse([x for x in log if x.startswith("docker build ")])
        self.assertEqual(self.refs_of(NEW), {NEW, "awg-router:latest", "awg-router-net:latest", "amnezia-awg2:latest"})
        c = self.get_state()["containers"]["amnezia-awg2"]
        self.assertEqual(c["image"], self.id_of(NEW))
        self.assertEqual((c["entrypoint"], c["healthcheck"], c["cmd"]), ("dumb-init", "none", ["/opt/amnezia/start.sh"]))
        self.assertIn("AmneziaWG runs on the new image", r.stdout)
        self.assertIsNone(self.refs_of(OLD_PANEL))
        self.assertIsNone(self.refs_of(OLD_SERVER))

    def test_one_image_to_one_image(self):
        """1.27.0 → дальше: прежний образ держат панель (до compose up), маршрутизатор, вход WireGuard (панель сделает
        заново), выключенный вход SOCKS5. Уходит, когда держать нечему; входы на нём — по Id."""
        prev = "sha256:" + "d" * 64
        self.set_state({"d": [PREV, "awg-router:latest", "awg-router-net:latest", "amnezia-awg2:latest"]},
                       {"awg-router": {"status": "running", "image": prev},
                        "awg-router-net": {"status": "running", "image": prev},
                        "awg-router-wg": {"status": "running", "image": prev, "id": "1" * 64},
                        "awg-router-socks": {"status": "exited", "image": prev, "id": "2" * 64},
                        "amnezia-awg2": own("d", mounts=[self.srv])})
        self.images(f"PANEL_IMAGE={NEW}\n")
        # маршрутизатор делает заново app.linkup (здесь его нет): как будто сделал
        body = self.UPDATE.replace('s["containers"]["awg-router"]["image"] = new\n',
                                   's["containers"]["awg-router"]["image"] = new\n'
                                   's["containers"]["awg-router-net"]["image"] = new\n')
        r, log = self.run_sh(body)
        self.assertIn("DONE", r.stdout, r.stdout + r.stderr)
        st = self.get_state()["containers"]
        self.assertEqual(st["amnezia-awg2"]["image"], self.id_of(NEW))
        # входы на прежнем образе ушли по Id (вход, сделанный панелью заново под тем же именем, имя не тронуло бы)
        self.assertIn("docker rm -f " + "1" * 64, log)
        self.assertIn("docker rm -f " + "2" * 64, log)
        self.assertNotIn("docker rm -f awg-router-wg", log)
        self.assertNotIn("awg-router-wg", st)
        self.assertNotIn("awg-router-socks", st)
        self.assertIsNone(self.refs_of(prev))                                  # прежний образ ушёл
        self.assertEqual(self.refs_of(NEW), {NEW, "awg-router:latest", "awg-router-net:latest", "amnezia-awg2:latest"})

    def test_input_made_again_by_the_panel_stays(self):
        """Вход WireGuard, который новая панель уже сделала заново (тот же адрес, новый образ), — не трогается."""
        prev = "sha256:" + "d" * 64
        self.set_state({"d": [PREV, "awg-router:latest", "awg-router-net:latest", "amnezia-awg2:latest"],
                        "a": [NEW]},
                       {"awg-router": {"status": "running", "image": prev},
                        "awg-router-wg": {"status": "running", "image": "sha256:" + "a" * 64, "id": "3" * 64},
                        "amnezia-awg2": own("d", mounts=[self.srv])})
        self.images(f"PANEL_IMAGE={NEW}\n")
        r, log = self.run_sh(self.UPDATE)
        self.assertIn("DONE", r.stdout, r.stdout + r.stderr)
        self.assertIn("awg-router-wg", self.get_state()["containers"])
        self.assertFalse([x for x in log if x.startswith("docker rm -f 3")])
        self.assertIsNone(self.refs_of(prev))

    def test_own_container_stopped_by_hand_keeps_its_image(self):
        """Свой контейнер, остановленный командой Docker, на обновлении не делается заново — и прежний образ остаётся: его
        держит контейнер, а -f не снимает с него ничего. (Выключенный в панели — делается: test_v127_ch4, Ч6.26.)"""
        prev = "sha256:" + "d" * 64
        self.set_state({"d": [PREV, "awg-router:latest", "awg-router-net:latest", "amnezia-awg2:latest"]},
                       {"awg-router": {"status": "running", "image": prev},
                        "amnezia-awg2": own("d", status="exited", policy="no", mounts=[self.srv])})
        self.images(f"PANEL_IMAGE={NEW}\n")
        r, log = self.run_sh("AMN_STOPPED=hand\n" + self.UPDATE)
        self.assertIn("DONE", r.stdout, r.stdout + r.stderr)
        st = self.get_state()["containers"]
        self.assertEqual(st["amnezia-awg2"]["image"], prev)
        self.assertEqual(st["amnezia-awg2"]["status"], "exited")
        self.assertIsNotNone(self.refs_of(prev))
        self.assertIn("amnezia-awg2:latest", self.refs_of(prev))               # имя своего контейнера — при нём

    def test_app_container_never_gets_our_name(self):
        """Контейнер приложения AmneziaVPN: маршрутизатору — образ под своим именем, имя amnezia-awg2 остаётся у образа
        приложения."""
        self.set_state({"b": [OLD_PANEL, "awg-router:latest"], "e": ["amnezia-awg2:latest"]},
                       {"awg-router": {"status": "running", "image": "sha256:" + "b" * 64},
                        "amnezia-awg2": {"status": "running", "image": "sha256:" + "e" * 64, "mounts": ["/opt/amnezia/awg"]}})
        self.images(f"PANEL_IMAGE={NEW}\n")
        r, log = self.run_sh(self.UPDATE)
        self.assertIn("DONE", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.refs_of("amnezia-awg2"), {"amnezia-awg2:latest"})
        self.assertEqual(self.id_of("amnezia-awg2"), "sha256:" + "e" * 64)
        self.assertIn("awg-router-net:latest", self.refs_of(NEW))
        self.assertEqual(self.get_state()["containers"]["amnezia-awg2"]["image"], "sha256:" + "e" * 64)

    def test_no_image_nothing_changed(self):
        """Образ не скачался и не собрался: установщик останавливается до маршрутизатора и своего контейнера."""
        self.set_state({"d": [PREV, "awg-router:latest", "awg-router-net:latest", "amnezia-awg2:latest"]},
                       {"awg-router": {"status": "running", "image": "sha256:" + "d" * 64},
                        "amnezia-awg2": own("d", mounts=[self.srv])})
        self.images(f"PANEL_IMAGE={NEW}\n")
        r, log = self.run_sh(self.UPDATE, PULL_FAILS=NEW, BUILD_FAILS="1")
        self.assertIn("DIE Build failed", r.stdout)
        self.assertNotIn("DONE", r.stdout)
        self.assertFalse([x for x in log if x.startswith(("docker create", "docker stop", "docker rename", "docker tag"))])
        self.assertEqual(self.refs_of("awg-router-net"), {PREV, "awg-router:latest", "awg-router-net:latest",
                                                          "amnezia-awg2:latest"})

    def test_built_here_once(self):
        """Без IMAGES (ветка) — одна сборка на месте, не две: тот же образ — маршрутизатору и своему контейнеру."""
        self.set_state({"b": [OLD_PANEL, "awg-router:latest"], "c": [OLD_SERVER, "amnezia-awg2:latest"]},
                       {"awg-router": {"status": "running", "image": "sha256:" + "b" * 64},
                        "amnezia-awg2": own("c", mounts=[self.srv])})
        r, log = self.run_sh(self.UPDATE)
        self.assertIn("DONE", r.stdout, r.stdout + r.stderr)
        self.assertEqual(len([x for x in log if x.startswith("docker build ")]), 1)
        self.assertIn(f"docker build --force-rm -t awg-router:latest {self.tmp}", log)
        new = self.id_of("awg-router:latest")
        self.assertEqual(self.id_of("awg-router-net"), new)
        self.assertEqual(self.id_of("amnezia-awg2"), new)


# ====================================================================== свой контейнер: точка входа и проверка здоровья
class OwnContainerTest(Shell):
    def test_every_server_container_names_its_entrypoint(self):
        """Сторож: каждый docker create / docker run контейнера сервера ("$SRV_NAME") называет точку входа, выключает
        проверку здоровья и даёт start.sh командой — у образа точка входа своя (панель)."""
        found = [c for w in ("docker create", "docker run") for c in commands(SH, w) if re.search(r'"\$SRV_NAME"(\s|$)', c)]
        self.assertTrue(found)
        for c in found:
            self.assertIn("--entrypoint dumb-init", c, c)
            self.assertIn("--no-healthcheck", c, c)
            self.assertRegex(c, r'"\$SRV_NAME" /opt/amnezia/start\.sh(\s|$)', c)

    def test_real_create(self):
        self.set_state({"a": [NEW, "awg-router:latest", "awg-router-net:latest"]}, {})
        r, log = self.run_sh('docker tag "$ROUTER" "$SRV_NAME"; AWG_PORT=41234; EXTRA_NETS=()\n'
                             'run_server_container && echo MADE\n')
        self.assertIn("MADE", r.stdout, r.stdout + r.stderr)
        c = self.get_state()["containers"]["amnezia-awg2"]
        self.assertEqual(c["image"], "sha256:" + "a" * 64)
        self.assertEqual((c["entrypoint"], c["healthcheck"], c["cmd"]), ("dumb-init", "none", ["/opt/amnezia/start.sh"]))
        self.assertEqual(c["status"], "running")


# ====================================================================== удаление панели: образ по одному Id
class UninstallImageTest(Shell):
    ONE = {"a": [NEW, "awg-router:latest", "amnezia-awg2:latest"]}

    def test_kept_own_container_keeps_the_image(self):
        for status in ("running", "exited"):
            with self.subTest(status=status):
                self.set_state(self.ONE, {"amnezia-awg2": own("a", status=status, mounts=[self.srv])})
                r, log = self.run_sh("panel_image_gone\necho DONE\n")
                self.assertIn("DONE", r.stdout, r.stderr)
                self.assertEqual(self.refs_of("sha256:" + "a" * 64), {NEW, "amnezia-awg2:latest"})   # имя панели ушло

    def test_nothing_uses_it_all_goes(self):
        self.set_state(self.ONE, {})
        r, log = self.run_sh("panel_image_gone\necho DONE\n")
        self.assertIn("DONE", r.stdout, r.stderr)
        self.assertIsNone(self.refs_of("sha256:" + "a" * 64))

    def test_a_copy_set_aside_keeps_it(self):
        """«Оставить»: свой контейнер, отложенный переносом на хост (-moved-), — на том же образе: образ остаётся."""
        self.set_state(self.ONE, {"amnezia-awg2-moved-20261213-101010": own("a", status="exited")})
        self.run_sh("panel_image_gone\n")
        self.assertIsNotNone(self.refs_of("sha256:" + "a" * 64))

    def test_image_gone_only_unused(self):
        self.set_state(self.ONE, {"amnezia-awg2": own("a", status="exited")})
        self.run_sh(f'image_gone "sha256:{"a" * 64}"\n')
        self.assertEqual(self.refs_of("sha256:" + "a" * 64), {NEW, "awg-router:latest", "amnezia-awg2:latest"})
        self.set_state(self.ONE, {})
        self.run_sh(f'image_gone "sha256:{"a" * 64}"\n')
        self.assertIsNone(self.refs_of("sha256:" + "a" * 64))

    def test_uninstall_uses_them(self):
        """Удаление: свой контейнер «убрать» — его образ через image_gone; образ панели — panel_image_gone; копии —
        spares_gone через image_gone. Ни одного -f по Id мимо проверки, что образом никто не пользуется."""
        u = sh_fn("uninstall")
        self.assertIn('image_gone "$img"', u)
        self.assertIn("panel_image_gone", u)
        self.assertLess(u.index("router_down"), u.index("panel_image_gone"))
        self.assertIn('image_gone "$img"', sh_fn("spares_gone"))
        for line in SH.splitlines():
            if re.search(r"docker image rm -f|docker rmi -f", line) and not line.lstrip().startswith("#"):
                self.assertIn('docker image rm -f "$1"', line, line)          # только в image_gone


# ====================================================================== откат: образы прежнего выпуска по его IMAGES
class OldImagesTest(Shell):
    """Папка панели — old (в ней data и awg-server/data), скачанная версия — new: её IMAGES, а не IMAGES папки панели
    (решения Ч, Ч4а.02: распакована рядом)."""

    def run_old(self, images, containers=None, version="1.26.0", end="&& echo PULLED", **env):
        for d in ("old", "new"):
            os.makedirs(os.path.join(self.tmp, d), exist_ok=True)
        with open(os.path.join(self.tmp, "new", "IMAGES"), "w") as f:
            f.write(images)
        with open(os.path.join(self.tmp, "old", "IMAGES"), "w") as f:
            f.write(f"PANEL_IMAGE={NEW}\n")                       # образ версии, с которой уходят
        self.set_state({}, containers or {})
        return self.run_sh(sh_fn("ver_ge") + sh_fn("old_images")
                           + f'old_images "{self.tmp}/old" {version} "{self.tmp}/new" {end}\n', **env)

    def test_release_before_1270_two_images(self):
        """Свой контейнер AmneziaWG есть — прежний установщик сделает его заново на своём образе сервера: оба образа."""
        r, log = self.run_old(f"PANEL_IMAGE={OLD_PANEL}\nSERVER_IMAGE={OLD_SERVER}\n",
                              {"amnezia-awg2": own("c", mounts=[os.path.join(self.tmp, "old", "awg-server", "data")])})
        self.assertIn("PULLED", r.stdout, r.stdout + r.stderr)
        self.assertEqual([x for x in log if x.startswith("docker pull")], [f"docker pull {OLD_PANEL}", f"docker pull {OLD_SERVER}"])

    def test_no_own_container_no_server_image(self):
        """Режим хоста и контейнер, поставленный не панелью: образ сервера 1.26.0 прежнему установщику не нужен — его не
        скачивают (стенд части 4: он оставался на диске навсегда, ~20 МБ)."""
        for containers in ({}, {"amnezia-awg2": own("e", mounts=["/opt/amnezia/awg"])}):
            r, log = self.run_old(f"PANEL_IMAGE={OLD_PANEL}\nSERVER_IMAGE={OLD_SERVER}\n", containers)
            self.assertIn("PULLED", r.stdout, r.stdout + r.stderr)
            self.assertEqual([x for x in log if x.startswith("docker pull")], [f"docker pull {OLD_PANEL}"], containers)

    def test_release_with_one_image(self):
        r, log = self.run_old(f"PANEL_IMAGE={PREV}\n")
        self.assertIn("PULLED", r.stdout, r.stdout + r.stderr)
        self.assertEqual([x for x in log if x.startswith("docker pull")], [f"docker pull {PREV}"])

    def test_one_that_does_not_come_stops_the_rollback(self):
        # свой контейнер есть — образ сервера прежнему установщику нужен, и он не пришёл
        r, _ = self.run_old(f"PANEL_IMAGE={OLD_PANEL}\nSERVER_IMAGE={OLD_SERVER}\n",
                            {"amnezia-awg2": own("c", mounts=[os.path.join(self.tmp, "old", "awg-server", "data")])},
                            end="|| echo STOP", PULL_FAILS=OLD_SERVER)
        self.assertIn("STOP", r.stdout)
        self.assertIn("Nothing was changed", r.stderr)


# ====================================================================== установщик читает только образ панели
class InstallerOneImageTest(unittest.TestCase):
    def test_installs_from_panel_image_only(self):
        """SERVER_IMAGE читает только откат (old_images: два образа выпуска до 1.27.0); установка и обновление — один
        образ; образа из awg-server/ установщик не собирает."""
        uses = [ln.strip() for ln in SH.splitlines() if "SERVER_IMAGE" in ln and not ln.lstrip().startswith("#")]
        self.assertEqual(uses[0], "for k in PANEL_IMAGE SERVER_IMAGE; do")
        # и в нём же — «только где прежний установщик делает свой контейнер заново»: не старше 1.22.0 (Ч4а.07) и свой есть
        self.assertEqual(len(uses), 3)
        self.assertTrue(uses[1].startswith('if [ "$k" = SERVER_IMAGE ] && [ -n "${2:-}" ] && ! ver_ge "$2" 1.22.0'), uses[1])
        self.assertTrue(uses[2].startswith('if [ "$k" = SERVER_IMAGE ] && ! docker inspect'), uses[2])
        self.assertIn('"$1/awg-server/data"', sh_fn("old_images"))
        self.assertIn('for k in PANEL_IMAGE SERVER_IMAGE; do', sh_fn("old_images"))
        self.assertNotRegex(SH, r'build_image [^\n]*awg-server')
        self.assertNotIn("KEEP_SRV_IMAGE=", SH)
        self.assertEqual(sh_fn("server_image").count("docker "), 1)            # только имя: ни скачивания, ни сборки

    def test_router_name_before_the_router_and_own_container(self):
        main = SH[SH.index("\npanel_image\n"):]
        i = main.index("then server_image; fi")
        for later in ("run_server_container --guard >", "\nrefresh_own_server\n", "router_up --refresh"):
            self.assertLess(i, main.index(later), later)

    def test_old_image_after_the_panel_started(self):
        main = SH[SH.index('step "Starting"'):]
        self.assertLess(main.index('die "The panel did not start"'), main.index("\nold_image_gone\n"))

    def test_old_inputs_by_id(self):
        f = sh_fn("old_image_gone")
        self.assertIn('docker rm -f "$id"', f)
        self.assertNotIn("docker rm -f awg-router", f)
        self.assertNotIn("image rm -f", f)                                    # прежний образ — без -f


# ====================================================================== обрыв обновления: прежние образы не остаются
class CutUpdateTest(Shell):
    """Стенд части 4: обновление, оборванное после того, как имена ушли на новый образ (i2, i3, u2–u4), оставляло прежний
    образ на диске навсегда — та же команда снова видела под именем панели только новый. Список прежних образов
    (data/old-images) пишется до первого изменения и разбирается в конце — этим запуском или следующим, и удалением."""
    UPDATE = UpdateTest.UPDATE

    def mark(self):
        try:
            with open(os.path.join(self.tmp, "data", "old-images")) as f:
                return f.read().split()
        except OSError:
            return None

    def write_mark(self, keys):
        os.makedirs(os.path.join(self.tmp, "data"), exist_ok=True)
        with open(os.path.join(self.tmp, "data", "old-images"), "w") as f:
            f.write("".join("sha256:" + k * 64 + "\n" for k in keys))

    def state_1260(self):
        self.set_state({"b": [OLD_PANEL, "awg-router:latest"], "c": [OLD_SERVER, "amnezia-awg2:latest"]},
                       {"awg-router": {"status": "running", "image": "sha256:" + "b" * 64},
                        "amnezia-awg2": own("c", mounts=[self.srv])})
        self.images(f"PANEL_IMAGE={NEW}\n")

    def test_mark_before_anything_changes(self):
        main = SH[SH.index('\nOLD_IMAGE_ID="$(docker image inspect'):]
        self.assertLess(main.index("\nold_images_mark\n"), main.index("\npanel_image\n"))
        self.assertIn("listed_images_gone", sh_fn("old_image_gone"))

    def test_cut_after_the_names_moved_then_the_same_command(self):
        """Обрыв на i2 (имя маршрутизатора у нового образа, контейнеры на прежних), потом та же команда: оба прежних
        образа (панели и сервера 1.26.0) ушли, список убран."""
        self.state_1260()
        cut = self.UPDATE[:self.UPDATE.index("AMN=amnezia-awg2")] + 'echo CUT\n'
        r, _ = self.run_sh(cut)
        self.assertIn("CUT", r.stdout, r.stdout + r.stderr)
        self.assertEqual(sorted(self.mark() or []), ["sha256:" + "b" * 64, "sha256:" + "c" * 64])
        r, _ = self.run_sh(self.UPDATE)
        self.assertIn("DONE", r.stdout, r.stdout + r.stderr)
        self.assertIsNone(self.refs_of(OLD_PANEL))
        self.assertIsNone(self.refs_of(OLD_SERVER))
        self.assertIsNone(self.mark())

    def test_cut_after_the_panel_started(self):
        """Обрыв на i3 (новая панель работает, прежний образ ещё есть): та же команда — прежний ушёл."""
        self.state_1260()
        r, _ = self.run_sh(self.UPDATE.replace("old_image_gone\n", "echo CUT; exit 0\n"))
        self.assertIn("CUT", r.stdout, r.stdout + r.stderr)
        self.assertIsNotNone(self.refs_of(OLD_PANEL))
        r, _ = self.run_sh(self.UPDATE)
        self.assertIn("DONE", r.stdout, r.stdout + r.stderr)
        self.assertIsNone(self.refs_of(OLD_PANEL))
        self.assertIsNone(self.mark())

    def test_never_a_container_not_made_by_the_panel(self):
        """Контейнер AmneziaWG, поставленный не панелью, со своим образом под именем amnezia-awg2: в список не попадает."""
        self.set_state({"b": [OLD_PANEL, "awg-router:latest"], "e": ["amnezia-awg2:latest"]},
                       {"awg-router": {"status": "running", "image": "sha256:" + "b" * 64},
                        "amnezia-awg2": own("e", mounts=["/opt/amnezia/awg"])})
        r, _ = self.run_sh('OLD_IMAGE_ID="$(docker image inspect -f \'{{.Id}}\' "$IMAGE" 2>/dev/null || true)"\n'
                           'old_images_mark\necho MARKED\n')
        self.assertIn("MARKED", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.mark(), ["sha256:" + "b" * 64])

    def test_listed_but_in_use_stays(self):
        """В списке образ, которым пользуется контейнер (выключенный свой на прежнем образе), — остаётся; образ под
        именем панели — тоже; остальное из списка уходит, список убран."""
        self.set_state({"d": [PREV, "amnezia-awg2:latest"], "a": [NEW, "awg-router:latest"], "b": [OLD_PANEL]},
                       {"awg-router": {"status": "running", "image": "sha256:" + "a" * 64},
                        "amnezia-awg2": own("d", status="exited", policy="no", mounts=[self.srv])})
        self.write_mark("abd")
        r, _ = self.run_sh("listed_images_gone\necho GONE\n")
        self.assertIn("GONE", r.stdout, r.stdout + r.stderr)
        self.assertIsNotNone(self.refs_of(PREV))
        self.assertIsNotNone(self.refs_of(NEW))
        self.assertIsNone(self.refs_of(OLD_PANEL))
        self.assertIsNone(self.mark())

    def test_the_image_under_the_panel_name_never(self):
        """Образ, собранный на месте (одно имя awg-router:latest — Docker по Id без -f его снял бы), в списке и без
        контейнера: под именем панели — остаётся."""
        self.set_state({"a": ["awg-router:latest"]}, {})
        self.write_mark("a")
        r, _ = self.run_sh("listed_images_gone\necho GONE\n")
        self.assertIn("GONE", r.stdout, r.stdout + r.stderr)
        self.assertEqual(self.refs_of("awg-router:latest"), {"awg-router:latest"})

    def test_uninstall_takes_them_too(self):
        """Удаление после оборванного обновления: прежний образ из списка уходит («убрать всё» убирает всё)."""
        u = sh_fn("uninstall")
        self.assertLess(u.index("panel_image_gone"), u.index("listed_images_gone"))
        self.set_state({"a": [NEW, "awg-router:latest"], "b": [OLD_PANEL]}, {})
        self.write_mark("b")
        r, _ = self.run_sh("panel_image_gone\nlisted_images_gone\necho GONE\n")
        self.assertIn("GONE", r.stdout, r.stdout + r.stderr)
        self.assertIsNone(self.refs_of(OLD_PANEL))
        self.assertIsNone(self.refs_of(NEW))


# ====================================================================== выпуск и Dependabot
class ReleaseTest(unittest.TestCase):
    def setUp(self):
        self.wf = read(".github", "workflows", "release.yml")

    def test_one_image_one_line(self):
        self.assertEqual(self.wf.count("docker/build-push-action@"), 1)
        self.assertNotIn("steps.server", self.wf)
        self.assertNotIn("SERVER_IMAGE", self.wf)
        self.assertIn("printf 'PANEL_IMAGE=%s\\n' \"$PANEL\" > \"$RUNNER_TEMP/IMAGES\"", self.wf)
        self.assertNotIn("context: awg-server", self.wf)

    def test_signatures_and_sbom_of_the_image(self):
        prov = re.findall(r"subject-digest: \$\{\{ (\S+) \}\}", self.wf)
        self.assertEqual(sorted(prov), ["needs.draft.outputs.panel", "steps.panel.outputs.digest"])
        self.assertNotIn("sbom-server", self.wf)
        self.assertIn("scan \"$PANEL\" sbom-panel.spdx.json", self.wf)

    def test_dependabot_where_dockerfiles_are(self):
        dep = read(".github", "dependabot.yml")
        dirs = re.findall(r"- package-ecosystem: docker\n\s+directory: (\S+)", dep)
        have = sorted("/" + os.path.relpath(dp, ROOT).replace(os.sep, "/").lstrip(".").lstrip("/")
                      for dp, _, fs in os.walk(ROOT) if "Dockerfile" in fs and ".git" not in dp.split(os.sep))
        self.assertEqual(sorted(dirs), have)
        self.assertEqual(dirs, ["/"])

    def test_upstream_says_one_image(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("upstream_25d", os.path.join(ROOT, "tools", "upstream.py"))
        upstream = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(upstream)
        for n, text in upstream.NOTES.items():
            self.assertNotIn("awg-server/Dockerfile", text, n)


if __name__ == "__main__":
    unittest.main()

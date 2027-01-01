"""1.27.0, этап 2.5, часть 1: один образ на всё — образ панели несёт и контейнеры серверов (свой AmneziaWG, вход WireGuard),
маршрутизатор и вход SOCKS5. Что нельзя сломать:
- у образа нет своей точки входа (CMD — панель), проверки здоровья и тома: Docker наследует их в каждый контейнер, который их
  не отключил, — вход WireGuard запустил бы панель вместо сервера, у маршрутизатора и входов была бы «проверка здоровья»
  панели (всегда «unhealthy», процесс раз в 30 с) и пустой том при каждом пересоздании (Н31);
- в образе — программы и скрипты контейнеров серверов и маршрутизатора (те же места, что в образе сервера до этапа 2.5);
- каждое тело создания контейнера панели называет свою точку входа и выключает проверку здоровья; новое место, где панель
  создаёт контейнер, — только с тем же (тест-сторож ниже);
- вход WireGuard и вход SOCKS5 уходят вместе со своими безымянными томами (`v=1`, Н31).
Каждая защита — тестом, который краснеет при её поломке (проверено ломкой: скрипт вне репозитория)."""
import ast
import fnmatch
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("DRY_RUN", "1")
os.environ.setdefault("PANEL_PASSWORD", "test-password")
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import config, routernet, socksbox, system, wginput  # noqa: E402

import test_v127_router as tr  # noqa: E402

NO_HEALTH = {"Test": ["NONE"]}
# точки входа контейнеров из одного образа: файл (или модуль) должен быть в образе
SERVER_START = ["dumb-init", "/opt/amnezia/start.sh"]
ROUTER_START = ["dumb-init", "/opt/amnezia/router.sh"]
SOCKS_START = ["python3", "-m", "app.socksstart"]
# программы, которые зовут start.sh и router.sh (и awg-quick / wg-quick внутри), → пакет alpine, который их даёт
NEEDS = {"dumb-init": "dumb-init", "iptables": "iptables", "modprobe": "kmod", "arping": "iputils-arping", "nft": "nftables",
         "ip": "iproute2", "bash": "bash"}


def read(*p) -> str:
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


def final_stage(text: str) -> list[str]:
    """Строки последней стадии Dockerfile (после последнего FROM), с продолжениями «\\» в одну строку."""
    lines, cur = [], ""
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        cur += (" " if cur else "") + s.rstrip("\\").strip()
        if not s.endswith("\\"):
            lines.append(cur)
            cur = ""
    last = max(i for i, x in enumerate(lines) if x.upper().startswith("FROM "))
    return lines[last:]


def apk_packages(stage: list[str]) -> set[str]:
    out = set()
    for x in stage:
        m = re.match(r"RUN\s+apk\s+add\s+(.*)", x)
        if m:
            out |= {w for w in m.group(1).split() if not w.startswith("-")}
    return out


def ignored(path: str, patterns: list[str]) -> bool:
    """.dockerignore так, как его читает Docker для простых шаблонов: последний подошедший решает, «!» — исключение;
    шаблон-папка закрывает всё внутри."""
    out = False
    for p in patterns:
        neg = p.startswith("!")
        p = p[1:] if neg else p
        p = p.strip("/")
        if fnmatch.fnmatch(path, p) or path.startswith(p + "/") or fnmatch.fnmatch(path, "*/" + p.split("**/")[-1]):
            out = not neg
    return out


class ImageTest(unittest.TestCase):
    """Сам образ: ни точки входа, ни проверки здоровья, ни тома; программы и скрипты серверов и маршрутизатора."""

    def setUp(self):
        self.stage = final_stage(read("Dockerfile"))

    def test_no_entrypoint_healthcheck_or_volume(self):
        for word in ("ENTRYPOINT", "HEALTHCHECK", "VOLUME"):
            self.assertFalse([x for x in self.stage if x.upper().startswith(word + " ")], word)
        self.assertIn('CMD ["python3", "-m", "app.main"]', self.stage)         # CMD — панель (Compose её не называет)

    def test_programs_of_the_server_and_router_containers(self):
        pk = apk_packages(self.stage)
        scripts = read("awg-server", "start.sh") + read("awg-server", "router.sh")
        for prog, pkg in NEEDS.items():
            if prog in ("dumb-init", "bash") or re.search(rf"\b{re.escape(prog)}\b", scripts):
                self.assertIn(pkg, pk, prog)
        for b in ("amneziawg-go", "awg", "awg-quick"):
            self.assertIn(f"/usr/bin/{b}", " ".join(x for x in self.stage if x.startswith("COPY --from=")), b)
        # wg и wg-quick — ссылками: сами файлы не в /usr/bin (Я8а.14; tests/test_v127_ya6e.py)
        self.assertIn("RUN ln -s /opt/awg-router/bin/wg /opt/awg-router/bin/wg-quick /usr/bin/", self.stage)

    def test_everything_the_server_image_had(self):
        # пакеты образа сервера до этапа 2.5 (awg-server/Dockerfile убран частью 3: образ один) — все в образе панели
        had = {"bash", "dumb-init", "iproute2", "iptables", "nftables", "kmod", "iputils-arping"}
        self.assertLessEqual(had, apk_packages(self.stage))
        self.assertFalse(os.path.exists(os.path.join(ROOT, "awg-server", "Dockerfile")))

    def test_start_scripts_in_place(self):
        copies = [x for x in self.stage if x.startswith("COPY ") and "--from=" not in x]
        dst = {}
        for x in copies:
            words = x.split()[1:]
            for src in words[:-1]:
                dst[src] = words[-1].rstrip("/") + "/" + os.path.basename(src) if words[-1].endswith("/") else words[-1]
        self.assertEqual(dst.get("awg-server/start.sh"), SERVER_START[1])
        self.assertEqual(dst.get("awg-server/router.sh"), ROUTER_START[1])
        run = " ".join(x for x in self.stage if x.startswith("RUN "))
        for f in (SERVER_START[1], ROUTER_START[1]):
            self.assertRegex(run, rf"chmod \S*7\S* [^&]*{re.escape(f)}", f)           # в git router.sh без x
        # папка сервера своего контейнера — на месте (туда монтируется его папка на хосте)
        self.assertIn("/opt/amnezia/awg", run)

    def test_dockerignore_lets_the_scripts_in(self):
        pats = [x.strip() for x in read(".dockerignore").splitlines() if x.strip() and not x.startswith("#")]
        for src in ("awg-server/start.sh", "awg-server/router.sh"):
            self.assertFalse(ignored(src, pats), src)
        # остальное в awg-server/ — папки серверов на сервере людей (ключи, клиенты, пароли SOCKS5): сборка на месте идёт
        # из папки установки, и ничто оттуда не должно попасть в образ; так же папка data/ панели и .env
        for secret in ("awg-server/data/awg0.conf", "awg-server/data/wireguard_server_private_key.key",
                       "awg-server/wg/awgw0.conf", "awg-server/socks/socks.conf", "awg-server/data.old-20261213-101010/x",
                       "data/state.json", ".env", ".env.bak", "data/panel_password.json"):
            self.assertTrue(ignored(secret, pats), secret)

    def test_socks_module_in_the_image(self):
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "app", "socksstart.py")))
        self.assertTrue(ignored("tests/x.py", [x.strip() for x in read(".dockerignore").splitlines() if x.strip()]))
        self.assertIn("COPY app ./app", self.stage)

    def test_panel_health_check_in_compose(self):
        dc = read("docker-compose.yml")
        m = re.search(r"\n    healthcheck:\n((?:      .*\n)+)", dc)
        self.assertTrue(m, "healthcheck панели в docker-compose.yml")
        self.assertIn('test: ["CMD", "python3", "-m", "app.health"]', m.group(1))
        self.assertIn("start_period: 120s", m.group(1))             # панель на 1 vCPU ставит правила дольше минуты


class BodiesTest(unittest.TestCase):
    """Тела создания контейнеров панели: своя точка входа и без проверки здоровья, без «Volumes»."""

    def check(self, b, start):
        self.assertEqual(b.get("Entrypoint"), start)
        self.assertEqual(b.get("Cmd"), [])
        self.assertEqual(b.get("Healthcheck"), NO_HEALTH)
        self.assertNotIn("Volumes", b)

    def test_router(self):
        self.check(routernet.router_body("awg-router-net", tr.LAY), ROUTER_START)

    def test_wireguard_input(self):
        self.check(wginput.create_body(4321, "/opt/awg-router/awg-server/wg", "awg-router-net"), SERVER_START)

    def test_socks_input(self):
        self.check(socksbox.create_body("/opt/awg-router/awg-server/socks", "awg-router:latest", tr.LAY), SOCKS_START)
        self.check(socksbox.create_body("/x", "awg-router:latest", {**tr.LAY, "driver": "veth"}), SOCKS_START)
        self.check(socksbox.create_body("/x", "awg-router:latest", {**tr.LAY, "driver": "veth", "host": True}), SOCKS_START)

    def test_port_change_keeps_the_containers_own(self):
        # смена порта своего контейнера AmneziaWG пересоздаёт его по docker inspect: точка входа и проверка здоровья —
        # те, что у него были (на одном образе своя у образа — панель)
        info = {"Id": "a" * 64, "Image": "sha256:" + "b" * 64,
                "Config": {"Image": "awg-router-net", "Entrypoint": SERVER_START, "Cmd": [], "Healthcheck": NO_HEALTH,
                           "ExposedPorts": {"51820/udp": {}}},
                "HostConfig": {"PortBindings": {"51820/udp": [{"HostIp": "", "HostPort": "51820"}]}}, "Mounts": []}
        b = system.recreate_body(info, info["Image"], 51820, 51821)
        self.assertEqual((b["Entrypoint"], b["Healthcheck"]), (SERVER_START, NO_HEALTH))

    def test_every_container_the_panel_makes(self):
        """Сторож: каждое `POST /containers/create` панели — из известного тела. Новое место создания — сначала своя точка
        входа и Healthcheck NONE в его теле, потом строка сюда."""
        known = {("routernet.py", "ensure_router", "router_body"), ("wginput.py", "ensure", "create_body"),
                 ("socksbox.py", "ensure", "create_body"), ("system.py", "recreate_with_port", "recreate_body")}
        found = set()
        app = os.path.join(ROOT, "app")
        for dp, _, fs in os.walk(app):
            for fn in fs:
                if not fn.endswith(".py"):
                    continue
                tree = ast.parse(read(os.path.relpath(os.path.join(dp, fn), ROOT)))
                for fnode in ast.walk(tree):
                    if not isinstance(fnode, ast.FunctionDef):
                        continue
                    for c in ast.walk(fnode):
                        if isinstance(c, ast.Call) and any(isinstance(a, (ast.JoinedStr, ast.Constant))
                                                           and "/containers/create" in ast.unparse(a) for a in c.args):
                            body = next((k.value for k in c.keywords if k.arg == "body"), None)
                            name = body.func.id if isinstance(body, ast.Call) and isinstance(body.func, ast.Name) else None
                            found.add((fn, fnode.name, name))
        self.assertEqual(found, known)


class RemoveTest(unittest.TestCase):
    """Вход WireGuard и вход SOCKS5 — прочь с безымянными томами (v=1)."""

    def run_with(self, fn, *a, **kw):
        calls = []
        info = {"Id": "c" * 64, "Mounts": [], "State": {"Running": True}}
        with mock.patch.object(system, "docker_api", side_effect=lambda m, p, **k: calls.append((m, p))), \
                mock.patch.object(system, "docker_get", return_value=info):
            fn(*a, **kw)
        return [p for m, p in calls if m == "DELETE"]

    def assert_v(self, paths, name):
        self.assertTrue(paths)
        for p in paths:
            self.assertTrue(p.startswith(f"/containers/{name}?"), p)
            self.assertIn("v=1", p.split("?", 1)[1].split("&"), p)

    def test_wireguard_input(self):
        with mock.patch.object(wginput, "host_dir", return_value=None):
            self.assert_v(self.run_with(wginput.remove), config.WG_NAME)
        self.assert_v(self.run_with(wginput.recreate), config.WG_NAME)

    def test_socks_input(self):
        self.assert_v(self.run_with(socksbox.recreate), config.SOCKS_NAME)
        with mock.patch.object(socksbox, "fw_drop", return_value=[]):
            self.assert_v(self.run_with(socksbox.remove, host=False), config.SOCKS_NAME)


if __name__ == "__main__":
    unittest.main()

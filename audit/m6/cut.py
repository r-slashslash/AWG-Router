"""Обрыв установщика на шаге (стенд Ф2; проверка Х — шаг o:<модуль>: запущен контейнер compose run с этим модулем). Ждёт условие шага, опрашивая Docker (сокет) и сеть входа раз в ~0,02 с, и
обрывает: mod — только контейнер compose run (перенос умер, установщик жив); kill — как пропало питание (группа процессов установщика, `docker compose`, процессы `python3 -m app.*`
контейнеров compose run и сами эти контейнеры — kill -9), ssh — kill -9 клиента ssh (сессия оборвана).
    cut.py <шаг> <kill|ssh> <PID группы или клиента ssh> <журнал установщика> <секунд ждать>
Шаги: r1 панель остановлена (откат); r2 во входе уже правила «до панели» и ещё страж; r3 стража нет, маршрутизатор
есть; r4 маршрутизатора нет, свой вход ещё не перезапущен; r5 установщик 1.26.0 начал свою часть; u1 начало
refresh_own_server; u2 прежний вход переименован, нового нет; u3 новый вход создан и не запущен; u4 «Starting», панели нет.
Часть 2б этапа 2.2 (вход WireGuard): w1 — откат: панель остановлена, вход WireGuard уже убран (wginput.remove), маршрутизатор
есть, у входа AmneziaWG ещё страж и нет правил «до панели»; n1 — удаление: панели уже нет (compose down), вход WireGuard
ещё есть; n2 — удаление: входа WireGuard уже нет, маршрутизатор ещё есть. kill убивает и все процессы install.sh (у
удаления под script они в своей сессии — без этого убивалась бы только оболочка стенда).
Часть 3в (режим хоста, служба WireGuard awg-router-wg): hw1 — откат: панель остановлена, файла службы уже нет, установщик
прежней версии ещё не начал; hn1 — удаление: панели нет, служба ещё есть; hn2 — службы уже нет, таблица панели на хосте
ещё стоит. r1 и r5 годятся и в режиме хоста.
Этап 2.3, часть 5б (перенос сервера контейнера приложения в свой — move_app): o:app.movehost check, o:app.movehost own (модуль
идёт); ma1 — контейнер приложения уже остановлен, ещё не переименован; ma2 — переименован (<имя>-app-…), своего ещё нет;
ma3 — свой создан, не запущен; ma4 — свой запущен, проверка awg0 ещё идёт; ma5 — перенос удался (строка в журнале), дальше
маршрутизатор и панель; o:app.leave --start — возврат после неудачи запускает прежний за воротами.
Этап 2.4, часть 5б (вход SOCKS5 awg-router-socks на путях ухода панели): sx0 — панели уже нет (остановлена или убрана), вход
SOCKS5 ещё есть; sx1 — входа SOCKS5 уже нет, а маршрутизатор, служба WireGuard хоста или awg0 хоста ещё есть (откат, удаление,
переход режима в обе стороны); su1 — обновление: новая панель работает, вход SOCKS5 на прежнем образе только что убран
установщиком (его делает заново проход панели).
Этап 2.4, часть 6б2 (удаление «убрать всё»): rs1 — сервер хоста остановлен модулем удаления (отметка awgr-uninstall-stop, awg0
нет), правила панели — ещё нет или только что; rs2 — сервер убран (хост — его конфиг, свой — контейнер); rs3 — посреди удаления
модуля ядра (apt-get remove / dpkg), rs4 — посреди сценария удаления пакета модуля (dkms remove): kill убивает и их — как
пропало питание.
Этап 2.5, часть 4 (один образ; окна держит обёртка docker стенда — slow_on, ~4 с): i1 — обновление: образ скачан, имени
awg-router:latest ему ещё нет (docker tag <ссылка> awg-router:latest ждёт); i2 — имя маршрутизатора awg-router-net уже у нового
образа, маршрутизатор и свой контейнер ещё на прежнем; i3 — новая панель запущена, прежний образ ещё на диске (docker image rm
ждёт).
Этап 2.5, часть 4б (новая установка с выключенными протоколами; окна ni0, ni2, ni3 держит обёртка docker стенда — ni_slow_on, ~4 с;
имена n1, n2 — уже у точек удаления части 2б этапа 2.2): ni0 — конфиг нового сервера уже сделан (app.initserver), контейнера
ещё нет; ni1 — запись выключателя AmneziaWG (data/awg-off.json, свой контейнер) есть, контейнера ещё нет (идёт app.linkup); ni2 — свой
контейнер создан (created), страж ещё не закрыт (нет off=1); ni3 — «Starting», первого состояния панели (data/state.json) ещё
нет; ni4 — первое состояние панели записано, панель ещё не готова (status.json нет), установщик ждёт её; nih1 — режим хоста:
панель делает сервер — запись выключателя (mode host) есть, его конфига ещё нет."""
import glob
import http.client
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.parse

POINT, ACTION, PID, LOG, WAIT = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4], float(sys.argv[5])


class UConn(http.client.HTTPConnection):
    def __init__(self):
        super().__init__("localhost", timeout=3)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(3)
        self.sock.connect("/var/run/docker.sock")


def dget(path):
    try:
        c = UConn()
        c.request("GET", path)
        r = c.getresponse()
        body = r.read()
        c.close()
        return json.loads(body) if r.status == 200 else None
    except (OSError, ValueError, http.client.HTTPException):
        return None


def cinfo(name):
    return dget(f"/containers/{name}/json")


def names():
    got = dget("/containers/json?all=1") or []
    return {n.lstrip("/"): c for c in got for n in c.get("Names", [])}


def tables(pid):
    if not pid:
        return ""
    p = subprocess.run(["nsenter", "-t", str(pid), "-n", "--", "nft", "list", "tables"], capture_output=True, text=True,
                       timeout=5)
    return p.stdout


def log_has(*words):
    try:
        with open(LOG, errors="replace") as f:
            t = f.read()
    except OSError:
        return False
    return any(w in t for w in words)


WGUNIT = "/etc/systemd/system/awg-router-wg.service"


def host_table():
    p = subprocess.run(["nft", "list", "table", "ip", "awgr"], capture_output=True, text=True, timeout=5)
    return p.returncode == 0


HM = ("hm1", "hm2", "hm3", "hm4", "hm5", "hm6", "hm7", "hm8")
MARK = "/opt/awg-router/data/host-move"
HOSTDIR = "/etc/amnezia/amneziawg"
OWNCONF = "/opt/awg-router/awg-server/data/awg0.conf"
WANTS_AWG = "/etc/systemd/system/multi-user.target.wants/awg-quick@awg0.service"


def own_awg0(pid):
    if not pid:
        return False
    try:
        with open(f"/proc/{pid}/net/dev") as f:
            return any(ln.strip().startswith("awg0:") for ln in f)
    except OSError:
        return False


def hm_cond():
    """hm1 — отметка записана, панель остановлена (служба хоста ещё работает); hm2 — служба хоста остановлена (awg0 на хосте
    нет), файлов своего ещё нет; hm3 — `movehost own` записал файлы (awg0.conf новее отметки), своего контейнера ещё нет;
    hm4 — свой создан (created или running, awg0 в нём ещё нет); hm5 — awg0 в своём поднялся, автозапуск службы ещё
    включён; hm6 — автозапуск службы выключен, папка хоста ещё на месте; hm7 — папка хоста отложена (.moved-), у своего ещё
    «no»; hm8 — перенос сделан (строка «Its files on the host are kept»), app.leave --host ещё не начался."""
    if not log_has("Moving the AmneziaWG server from the host"):
        return False
    if not os.path.exists(MARK) and POINT != "hm8":
        return False
    pan = cinfo("awg-router") or {}
    if (pan.get("State") or {}).get("Running"):
        return False
    host_awg0 = os.path.isdir("/sys/class/net/awg0")
    if POINT == "hm1":
        return host_awg0
    if POINT == "hm2":
        return not host_awg0 and not os.path.exists(OWNCONF)
    if POINT == "hm3":
        try:
            newer = os.path.getmtime(OWNCONF) >= os.path.getmtime(MARK) - 1
        except OSError:
            return False
        return newer and cinfo("amnezia-awg2") is None
    own = cinfo("amnezia-awg2") or {}
    st = own.get("State") or {}
    if POINT == "hm4":
        return bool(own) and st.get("Status") in ("created", "running") and not own_awg0(st.get("Pid"))
    if POINT == "hm5":
        return own_awg0(st.get("Pid")) and os.path.lexists(WANTS_AWG)
    if POINT == "hm6":
        return bool(own) and not os.path.lexists(WANTS_AWG) and os.path.isdir(HOSTDIR)
    if POINT == "hm7":
        return bool(own) and not os.path.isdir(HOSTDIR)
    return log_has("Its files on the host are kept")


NI = ("ni0", "ni1", "ni2", "ni3", "ni4", "nih1")
NIDATA = "/opt/awg-router/data"
GUARD = "/opt/awg-router/awg-server/data/awgr-guard-awg0.nft"


def jread(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def ni_cond():
    """Шаги новой установки (часть 4б): ni1 — запись выключателя своего контейнера есть, контейнера нет; ni2 — контейнер
    создан, страж не закрыт; ni3 — «Starting», state.json нет; ni4 — state.json есть, status.json нет, установщик ждёт; nih1 — запись
    выключателя режима хоста есть, конфига сервера хоста нет."""
    rec = jread(os.path.join(NIDATA, "awg-off.json"))
    if POINT == "ni0":         # конфиг нового сервера (app.initserver) уже есть, контейнера ещё нет — запись какая есть
        return log_has("Installing AmneziaWG into container") and os.path.exists(OWNCONF) and cinfo("amnezia-awg2") is None
    if POINT == "ni1":
        return isinstance(rec, dict) and rec.get("mode") == "container" and cinfo("amnezia-awg2") is None
    if POINT == "ni2":
        i = cinfo("amnezia-awg2") or {}
        if (i.get("State") or {}).get("Status") != "created" or not log_has("Installing AmneziaWG into container"):
            return False
        try:
            with open(GUARD) as f:
                g = f.read()
        except OSError:
            g = ""
        return "off=1" not in g
    if POINT == "ni3":
        return log_has("Starting") and not os.path.exists(os.path.join(NIDATA, "state.json"))
    if POINT == "ni4":
        return log_has("Waiting for start-up") and os.path.exists(os.path.join(NIDATA, "state.json")) \
            and not os.path.exists(os.path.join(NIDATA, "status.json"))
    return isinstance(rec, dict) and rec.get("mode") == "host" and not os.path.exists(os.path.join(HOSTDIR, "awg0.conf"))


C5 = ("lh", "mr0", "mh1", "mh2", "mh3", "mh4", "mh5", "mh6", "sh1", "mvt")


def c5_cond():
    """Проверка Ч, часть 4б. lh — «хост → контейнер»: перенос сделан, правила режима хоста снимаются (панель стоит).
    «Контейнер → хост» (move_server): mh1 — прежний контейнер остановлен, ещё не переименован; mh2 — переименован, конфига хоста
    ещё нет; mh3 — конфиг хоста есть, awg0 на хосте ещё нет; mh4 — awg0 на хосте работает, установщик ещё не написал, что
    перенёс; mh5 — снимается маршрутизатор. sh1 — обновление в режиме хоста: «Removing the router of the container mode», панель
    стоит, службы WireGuard уже нет. mvt — контейнер приложения перенесён в свой, автозапуск панели уже «unless-stopped»."""
    pan = cinfo("awg-router") or {}
    if (pan.get("State") or {}).get("Running"):
        return False
    if POINT == "lh":
        return log_has("Taking the panel's rules of host mode off the host")
    if POINT == "mvt":
        # решения Ч, часть 3б: панель — «always» до своего запуска (Ч4б.02); раньше ждали здесь «unless-stopped»
        return log_has("The AmneziaWG server runs in the panel's container")
    if POINT == "sh1":
        return log_has("Removing the router of the container mode") and not os.path.exists(WGUNIT)
    if not log_has("Moving AmneziaWG from container"):
        return False
    conf = os.path.exists(os.path.join(HOSTDIR, "awg0.conf"))
    up = os.path.isdir("/sys/class/net/awg0")
    if POINT == "mh6":      # решения Ч, часть 3б: переехал, маршрутизатора уже нет, новая панель ещё не запущена
        return log_has("AmneziaWG runs on the host") and log_has("Removing the router of the container mode") and "awg-router-net" not in names()
    if POINT == "mh5":
        return log_has("Removing the router of the container mode")
    if POINT == "mh4":
        return conf and up and not log_has("AmneziaWG runs on the host")
    if POINT == "mh3":
        return conf and not up
    n = names()
    moved = any(k.startswith("amnezia-awg2-moved-") for k in n)
    if POINT == "mh2":
        return moved and not conf
    cur = n.get("amnezia-awg2") or {}
    if POINT == "mr0":      # решения Ч, часть 4б (Ч4б.11): прежний сервер хоста уже в стороне, контейнер ещё работает
        return not conf and bool(cur) and cur.get("State") == "running" and bool(glob.glob("/etc/amnezia/amneziawg.removed-*"))
    return not moved and bool(cur) and cur.get("State") == "exited"


inp0 = cinfo("amnezia-awg2") or {}
started0 = (inp0.get("State") or {}).get("StartedAt")
seen = {"panel_down": False, "router_gone": False, "panel_gone": False}


def cond():
    if POINT in ("r1", "r2", "r3", "r4", "r5", "s1"):
        pan = cinfo("awg-router") or {}
        if not (pan.get("State") or {}).get("Running"):
            seen["panel_down"] = True
        if not seen["panel_down"]:
            return False
        if POINT == "r1":
            return True
        if POINT == "s1":       # проверка Х: откат запустил остановленный вход (ворота закрыты), правил «до панели» ещё нет
            inp = cinfo("amnezia-awg2") or {}
            st = inp.get("State") or {}
            pid = st.get("Pid")
            return bool(st.get("Running")) and st.get("StartedAt") != started0 and cinfo("awg-router-net") is not None \
                and "table ip awgr\n" not in tables(pid)
        inp = cinfo("amnezia-awg2") or {}
        pid = (inp.get("State") or {}).get("Pid")
        router = cinfo("awg-router-net")
        if POINT == "r2":
            t = tables(pid)
            return "table ip awgr\n" in t and "awgr_guard" in t
        if POINT == "r3":
            t = tables(pid)
            return router is not None and pid and "awgr_guard" not in t
        if router is None:
            seen["router_gone"] = True
        if POINT == "r4":
            return router is None and (inp.get("State") or {}).get("StartedAt") == started0
        if POINT == "r5":
            return seen["router_gone"] and log_has("Checking the system")
    if POINT == "w1":          # часть 2б: вход WireGuard убран первым, остальное ещё не тронуто
        pan = cinfo("awg-router") or {}
        if not (pan.get("State") or {}).get("Running"):
            seen["panel_down"] = True
        if not seen["panel_down"] or cinfo("awg-router-wg") is not None or cinfo("awg-router-net") is None:
            return False
        inp = cinfo("amnezia-awg2") or {}
        t = tables((inp.get("State") or {}).get("Pid"))
        return "awgr_guard" in t and "table ip awgr\n" not in t
    if POINT in ("n1", "n2"):  # часть 2б: удаление панели
        if cinfo("awg-router") is None:
            seen["panel_gone"] = True
        if not seen["panel_gone"]:
            return False
        if POINT == "n1":
            return cinfo("awg-router-wg") is not None
        return cinfo("awg-router-wg") is None and cinfo("awg-router-net") is not None
    if POINT == "hw1":         # часть 3в, режим хоста: откат — панель остановлена, служба WireGuard уже убрана, установщик
        # прежней версии ещё не начал (в режиме хоста больше снимать нечего: правила на хосте — их сменит прежняя панель)
        pan = cinfo("awg-router") or {}
        if not (pan.get("State") or {}).get("Running"):
            seen["panel_down"] = True
        return seen["panel_down"] and not os.path.exists(WGUNIT) and not log_has("Checking the system")
    if POINT in ("hn1", "hn2"):  # часть 3в, режим хоста: удаление — панели уже нет; hn1 — служба WireGuard ещё есть; hn2 —
        # её уже нет, а правила панели на хосте ещё стоят (снятие — следующий шаг app.uninstall)
        if cinfo("awg-router") is None:
            seen["panel_gone"] = True
        if not seen["panel_gone"]:
            return False
        if POINT == "hn1":
            return os.path.exists(WGUNIT)
        return not os.path.exists(WGUNIT) and host_table()
    if POINT in ("ma1", "ma2", "ma3", "ma4", "ma5"):   # часть 5б: перенос в свой контейнер
        if not log_has("Moving the AmneziaWG server from container"):
            return False
        n = names()
        app = [k for k in n if re.match(r"amnezia-awg2?-app-", k)]
        cur = n.get("amnezia-awg2") or {}
        if POINT == "ma1" and not cur:
            cur = n.get("amnezia-awg") or {}
        st = cur.get("State") if isinstance(cur.get("State"), str) else ""
        if POINT == "ma1":
            pan = cinfo("awg-router") or {}
            return not app and bool(cur) and st in ("exited", "created") and not (pan.get("State") or {}).get("Running")
        if POINT == "ma2":
            return bool(app) and not cur
        if POINT == "ma3":
            return bool(app) and st == "created"
        if POINT == "ma4":
            return bool(app) and st == "running" and not log_has("The AmneziaWG server runs in the panel's container",
                                                                    "did not come up in the panel's container")
        return log_has("The AmneziaWG server runs in the panel's container")
    if POINT in HM:            # часть 6в: перенос сервера хоста в свой контейнер (move_host)
        return hm_cond()
    if POINT in ("sx0", "sx1"):   # этап 2.4, часть 5б
        pan = cinfo("awg-router") or {}
        if not (pan.get("State") or {}).get("Running"):
            seen["panel_down"] = True
        sx = cinfo("awg-router-socks")
        if sx is not None:
            seen["socks_seen"] = True
        if not seen["panel_down"]:
            return False
        if POINT == "sx0":
            return sx is not None
        return sx is None and seen.get("socks_seen", False) and (
            cinfo("awg-router-net") is not None or os.path.exists(WGUNIT) or os.path.isdir("/sys/class/net/awg0"))
    if POINT == "su1":            # этап 2.4, часть 5б: новая панель работает, вход на прежнем образе убран
        sx = cinfo("awg-router-socks")
        if sx is not None:
            seen["socks_seen"] = True
        pan = cinfo("awg-router") or {}
        return log_has("Starting") and bool((pan.get("State") or {}).get("Running")) and sx is None \
            and seen.get("socks_seen", False)
    if POINT in ("rs1", "rs2", "rs3", "rs4"):   # этап 2.4, часть 6б2: удаление «убрать всё»
        if cinfo("awg-router") is None:
            seen["panel_gone"] = True
        if not seen["panel_gone"]:
            return False
        if POINT == "rs1":
            return os.path.exists(os.path.join(HOSTDIR, "awgr-uninstall-stop")) and not os.path.isdir("/sys/class/net/awg0")
        if POINT == "rs2":
            return log_has("The AmneziaWG server on the host is removed", "Container amnezia-awg2 removed")
        if POINT == "rs4":   # посреди самого dpkg: сценарий удаления пакета модуля (dkms remove) идёт
            p = subprocess.run(["pgrep", "-f", "dkms .*(remove|uninstall)|amneziawg-dkms\\.prerm"], capture_output=True, text=True)
            return p.returncode == 0
        p = subprocess.run(["pgrep", "-f", "apt-get remove .*amneziawg|dpkg .*amneziawg"], capture_output=True, text=True)
        return p.returncode == 0
    if POINT in ("i1", "i2", "i3"):   # этап 2.5, часть 4: один образ
        p = subprocess.run(["pgrep", "-af", "sbin/docker (tag|image rm) "], capture_output=True, text=True).stdout
        if POINT == "i1":
            return re.search(r"docker tag \S+ awg-router:latest(\s|$)", p) is not None
        if POINT == "i2":
            return "docker tag awg-router:latest awg-router-net" in p
        return log_has("Starting") and "docker image rm " in p
    if POINT in NI:                   # этап 2.5, часть 4б: новая установка
        return ni_cond()
    if POINT in C5:                   # проверка Ч, часть 4б
        return c5_cond()
    if POINT.startswith("l:"):        # проверка Я, 8а: в журнале установщика появились слова (пробел — «+»)
        w, _, late = POINT[2:].partition("@")          # «l:слова@сек» — спустя столько секунд после слов
        if not log_has(w.replace("+", " ")):
            return False
        seen.setdefault("l", time.time())
        return time.time() - seen["l"] >= float(late or 0)
    if POINT.startswith("pl:"):       # исправления Я, 6б: посреди скачивания образа — столько слоёв docker pull уже распаковал (и ещё скачивает)
        n = 0
        for f in ("pull.log", "old-pull.log"):         # old-pull.log — образы прежней версии перед откатом
            p = "/opt/awg-router/data/" + f
            if os.path.exists(p) and time.time() - os.path.getmtime(p) < 60:
                with open(p, errors="replace") as g:
                    n = max(n, g.read().count("Pull complete"))
        return n >= int(POINT[3:]) and subprocess.run(["pgrep", "-f", "docker pull"], capture_output=True).returncode == 0
    if POINT.startswith("p:"):        # …или работает программа с такими словами в команде (dpkg, dkms) — и уже 2 с
        got = [ln for ln in subprocess.run(["pgrep", "-af", POINT[2:].replace("+", " ")], capture_output=True, text=True).stdout.splitlines()
               if "cut.py" not in ln and "CUT=" not in ln]          # не сам стенд: слова шага есть и в его командах
        seen.setdefault("p", 0)
        seen["p"] = (seen["p"] or time.time()) if got else 0
        return bool(seen["p"]) and time.time() - seen["p"] > 2
    if POINT in ("up1", "up2", "up3"):  # …Compose меняет контейнер панели: up1 — новый уже есть под временным именем, прежний ещё работает; up2 — прежнего
        n = names()                    # под своим именем уже нет; up3 — новый под своим именем, ещё не запущен
        tmp = any(k.endswith("_awg-router") for k in n)
        st = (n.get("awg-router") or {}).get("State")
        return {"up1": tmp and st == "running", "up2": tmp and st is None, "up3": not tmp and st == "created"}[POINT]
    if POINT == "put":                # проверка Я, 8а: put_code — прежняя папка app уже в стороне или новая ещё не вся на месте
        return bool(glob.glob("/opt/awg-router/.new-*.app")) or not os.path.exists("/opt/awg-router/app/version.py")
    if POINT == "put2":               # …app уже новая, docker-compose.yml, IMAGES и install.sh ещё прежние
        return bool(glob.glob("/opt/awg-router/.new-*/install.sh")) and not glob.glob("/opt/awg-router/.new-*/app") \
            and not glob.glob("/opt/awg-router/.new-*.app") and log_has("Downloading AWG Router")
    if POINT.startswith("o:"):
        mod = POINT[2:].replace("+", " ")     # часть 5б: «o:app.movehost+check» — пробел в строке ST workflow нельзя
        flt = urllib.parse.quote(json.dumps({"label": ["com.docker.compose.oneoff=True"]}))
        for c in dget(f"/containers/json?filters={flt}") or []:
            if mod in " ".join(c.get("Command", "").split()):
                return True
        return False
    if POINT == "u1":
        return log_has("Updating the AmneziaWG container")
    if POINT == "u2":
        n = names()
        return "amnezia-awg2" not in n and any(k.startswith("amnezia-awg2-prev-") for k in n)
    if POINT == "u3":
        i = cinfo("amnezia-awg2") or {}
        return (i.get("State") or {}).get("Status") == "created"
    if POINT == "u4":
        pan = cinfo("awg-router") or {}
        return log_has("Starting") and not (pan.get("State") or {}).get("Running")
    return False


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


t0 = time.time()
while time.time() - t0 < WAIT:
    if cond():
        break
    if ACTION in ("kill", "power") and not alive(PID):
        print(f"CUT {POINT} not hit: the installer ended after {time.time() - t0:.1f}s", flush=True)
        sys.exit(2)
    time.sleep(0.005 if POINT in ("hm6", "hm7", "nih1", "mh1", "mh3", "mr0", "put", "put2", "pl:1", "pl:2", "pl:3", "pl:4", "up1", "up2", "up3") else 0.02)   # часть 6в: окна hm6, hm7 — доли секунды; 4б: nih1
else:
    print(f"CUT {POINT} not hit in {WAIT:.0f}s", flush=True)
    sys.exit(3)

hit = time.time()
if ACTION == "power":            # проверка Я, 8а (только в виртуальной машине): питание пропало — перезагрузка без записи на диск
    with open("/dev/console", "w") as f:
        print(f"CUT {POINT} power at +{hit - t0:.2f}s", file=f, flush=True)
    open("/proc/sysrq-trigger", "w").write("b")
    time.sleep(30)
if ACTION == "ssh":
    os.kill(PID, signal.SIGKILL)
elif ACTION == "int":
    os.killpg(PID, signal.SIGINT)  # Ctrl+C в терминале установщика: SIGINT всей группе переднего плана
elif ACTION == "mod":
    # исправления Х (Х1-07): умер только перенос (нехватка памяти), установщик жив — он запустит панель 1.27.0 снова
    for cid in subprocess.run(["docker", "ps", "-q", "--filter", "label=com.docker.compose.oneoff=True"],
                              capture_output=True, text=True).stdout.split():
        subprocess.run(["docker", "kill", cid], capture_output=True)
else:
    try:
        os.killpg(PID, signal.SIGKILL)
    except OSError:
        pass
    subprocess.run(["pkill", "-9", "-f", "install.sh"], check=False)   # часть 2б: и под script (своя сессия)
    subprocess.run(["pkill", "-9", "-f", "docker compose|docker-compose"], check=False)
    # часть 5б этапа 2.4: не программа входа SOCKS5 (python3 -m app.socksinput — процесс своего контейнера, не установщика)
    subprocess.run(["pkill", "-9", "-f", "python3 -m app\\.(main|leave|uninstall|linkup|movehost|webfront|initserver)"], check=False)
    if POINT in ("rs3", "rs4"):     # часть 6б2: и удаление пакета модуля — как пропало питание посреди dpkg
        subprocess.run(["pkill", "-9", "-f", "apt-get|dpkg|dkms"], check=False)
    for cid in subprocess.run(["docker", "ps", "-q", "--filter", "label=com.docker.compose.oneoff=True"],
                              capture_output=True, text=True).stdout.split():
        subprocess.run(["docker", "kill", cid], capture_output=True)
print(f"CUT {POINT} {ACTION} at +{hit - t0:.2f}s", flush=True)
if POINT in ("rs1", "rs2", "rs3", "rs4"):   # часть 6б2: что было в миг обрыва
    own = cinfo("amnezia-awg2") or {}
    dk = subprocess.run(["dpkg-query", "-W", "-f=${db:Status-Abbrev}", "amneziawg-dkms"], capture_output=True, text=True).stdout.strip()
    print(f"CUT {POINT} state: stop_mark={os.path.exists(os.path.join(HOSTDIR, 'awgr-uninstall-stop'))} "
          f"host_awg0={os.path.isdir('/sys/class/net/awg0')} host_table={host_table()} hostconf={os.path.exists(HOSTDIR + '/awg0.conf')} "
          f"own={(own.get('State') or {}).get('Status')} module_loaded={os.path.isdir('/sys/module/amneziawg')} dkms=[{dk or 'none'}]",
          flush=True)
if POINT in ("i1", "i2", "i3"):   # этап 2.5, часть 4: имена образов и образы контейнеров в миг обрыва
    def iid(n):
        return ((dget("/images/" + urllib.parse.quote(n, safe="") + "/json") or {}).get("Id") or "-")[7:19]
    cs = {n: (cinfo(n) or {}).get("Image", "")[7:19] or "-" for n in ("awg-router", "awg-router-net", "amnezia-awg2",
                                                                         "awg-router-wg", "awg-router-socks")}
    print(f"CUT {POINT} state: latest={iid('awg-router:latest')} net={iid('awg-router-net')} amnezia-awg2={iid('amnezia-awg2')} "
          f"containers={cs}", flush=True)
if POINT in NI:                 # часть 4б: что было в миг обрыва
    own = cinfo("amnezia-awg2") or {}
    pan = cinfo("awg-router") or {}
    try:
        with open(GUARD) as f:
            g = f.readline().strip()
    except OSError:
        g = "none"
    print(f"CUT {POINT} state: awg-off.json={jread(os.path.join(NIDATA, 'awg-off.json'))} "
          f"new-install.json={jread(os.path.join(NIDATA, 'new-install.json'))} "
          f"state.json={os.path.exists(os.path.join(NIDATA, 'state.json'))} "
          f"own={(own.get('State') or {}).get('Status')}/{(own.get('HostConfig') or {}).get('RestartPolicy', {}).get('Name')} "
          f"guard=[{g}] hostconf={os.path.exists(os.path.join(HOSTDIR, 'awg0.conf'))} "
          f"host_awg0={os.path.isdir('/sys/class/net/awg0')} panel={(pan.get('State') or {}).get('Status')}", flush=True)
if POINT in C5:
    n = names()
    pan = cinfo("awg-router") or {}
    print(f"CUT {POINT} state: containers={ {k: v.get('State') for k, v in n.items() if k.startswith('amnezia') or k.startswith('awg-router')} } "
          f"hostconf={os.path.exists(HOSTDIR + '/awg0.conf')} host_awg0={os.path.isdir('/sys/class/net/awg0')} "
          f"autostart={os.path.lexists(WANTS_AWG)} wgunit={os.path.exists(WGUNIT)} "
          f"panel_policy={(pan.get('HostConfig') or {}).get('RestartPolicy', {}).get('Name')}", flush=True)
if POINT in HM:                 # часть 6в: что было в миг обрыва (по ним видно, попал ли обрыв в свой шаг)
    own = cinfo("amnezia-awg2") or {}
    print(f"CUT {POINT} state: mark={os.path.exists(MARK)} host_awg0={os.path.isdir('/sys/class/net/awg0')} "
          f"autostart={os.path.lexists(WANTS_AWG)} hostdir={os.path.isdir(HOSTDIR)} "
          f"own={(own.get('State') or {}).get('Status')}/{(own.get('HostConfig') or {}).get('RestartPolicy', {}).get('Name')} "
          f"own_awg0={own_awg0((own.get('State') or {}).get('Pid'))} router={'yes' if cinfo('awg-router-net') else 'no'}",
          flush=True)

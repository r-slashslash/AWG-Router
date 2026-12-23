"""Запуск входа SOCKS5 в его контейнере (1.27.0, этап 2.4, часть 3б): страж — раньше программы (С26).

Контейнер `awg-router-socks` (образ панели) начинает с этого модуля от root с одной возможностью ядра для сети (NET_ADMIN) и
двумя для смены пользователя: ставит страж из файла, который панель пишет до контейнера (`guard.nft` в его папке), адреса
пользователей (маршрут `local` на всю подсеть) и единственную дорогу от них — на адрес готовности маршрутизатора; потом
становится пользователем программы (config.SOCKS_UID, без возможностей ядра) и запускает программу входа (app.socksinput).

- нет файла стража (удалили руками, папку подменили) — закрытый страж, **программа не запускается**: без панели у входа нет
  ни пользователей, ни дороги; панель пишет файл каждым проходом — появился, и вход запускается сам (раз в RETRY, Ч3б.06);
- файл есть, а связи с маршрутизатором ещё нет (связь вида veth: пару панель кладёт после запуска) или страж не встал —
  закрытый страж, программа запускается: порт она получит от панели только после настоящего стража (Engine);
- закрытый страж и тот не встал (nft не работает) — программа не запускается, попытка — раз в RETRY.
Только стандартная библиотека; из панели не импортирует ничего."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time

D = os.environ.get("AWGR_SOCKS_DIR", "/opt/awgr-socks")
UID = int(os.environ.get("AWGR_SOCKS_UID", "39180"))
GUARD = "guard.nft"
TABLE = "awgr_sguard"
LINK_TOKEN = "@LINK@"
RETRY = 2            # с: стража поставить не вышло (нет файла, nft не работает) — смотреть снова

# закрытый страж — тот же текст, что routernet.socks_closed_ruleset (тест сверяет)
CLOSED = (f"table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n"
          "\tchain g_out {\n\t\ttype filter hook output priority filter - 2; policy accept;\n"
          "\t\tdrop\n\t}\n"
          "\tchain g_in {\n\t\ttype filter hook input priority filter - 2; policy accept;\n"
          "\t\tdrop\n\t}\n}\n")


def header(text: str) -> dict:
    """Первая строка файла стража: «# awgr-guard kind=socks input=… ready=… subnet=… table=…»."""
    first = (text or "").split("\n", 1)[0]
    if not first.startswith("# awgr-guard "):
        return {}
    return dict(kv.split("=", 1) for kv in first[len("# awgr-guard "):].split() if "=" in kv)


def _run(cmd: list[str], text: str | None = None) -> bool:
    try:
        return subprocess.run(cmd, input=text, capture_output=True, text=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def link_of(ip: str) -> str | None:
    """Интерфейс связи — по постоянному адресу входа (имена eth* у Docker меняются, у пары veth — VETH_NAME)."""
    try:
        p = subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True, timeout=10)
        for x in json.loads(p.stdout or "[]"):
            for a in x.get("addr_info") or []:
                if a.get("family") == "inet" and a.get("local") == ip:
                    return x.get("ifname")
    except (OSError, ValueError, TypeError, subprocess.TimeoutExpired):
        pass
    return None


def routes(h: dict, link: str | None) -> list[str]:
    """Команды `ip -batch`: адреса пользователей — свои (маршрут local на всю подсеть); есть связь — от них единственная
    дорога на адрес готовности (то же, что routernet.socks_guard_routes)."""
    rt, sub = h.get("table", "7000"), h["subnet"]
    out = [f"rule del pref {rt}", f"route flush table {rt}", f"route replace local {sub} dev lo table local"]
    if link:
        out += [f"route replace default via {h['ready']} dev {link} onlink table {rt}",
                f"rule add pref {rt} from {sub} lookup {rt}"]
    return out


def setup(d: str = D) -> str:
    """Страж входа. → "guarded" (настоящий), "closed" (закрытый: связи нет или страж не встал — программа запускается, порт
    получит позже), "none" (файла стража нет — программа не запускается), "broken" (и закрытый не встал — тоже нет)."""
    try:
        with open(os.path.join(d, GUARD), encoding="utf-8") as f:
            text = f.read()
    except OSError:
        text = None
    h = header(text or "")
    if text is None or not all(h.get(k) for k in ("input", "ready", "subnet")):
        print("AWG Router SOCKS5: no guard file — the program is not started until the panel writes it", flush=True)
        _run(["nft", "-f", "-"], CLOSED)
        return "none"
    link = link_of(h["input"])
    good = bool(link) and _run(["nft", "-f", "-"], text.replace(LINK_TOKEN, link))
    if not good:
        print("AWG Router SOCKS5: no link to the router — users wait for it", flush=True)
        if not _run(["nft", "-f", "-"], CLOSED):
            print("AWG Router SOCKS5: nft does not work — the program is not started", flush=True)
            return "broken"
    _run(["ip", "-force", "-batch", "-"], "\n".join(routes(h, link if good else None)) + "\n")
    return "guarded" if good else "closed"


def drop_privileges(uid: int = UID) -> None:
    """Пользователь программы: не root, без групп хоста — возможности ядра уходят вместе с root (без «keep caps»)."""
    os.setgroups([])
    os.setgid(uid)
    os.setuid(uid)
    if os.geteuid() == 0 or os.getuid() == 0:
        raise OSError("still root")


def _until_guarded() -> None:
    """Страж (хотя бы закрытый) стоит, и файл его есть — можно запускать программу. До этого — ждать: контейнер живёт, а
    программы нет. Раньше ждал вечно: панель файл писала, а SOCKS5 не работал, пока его не выключат и не включат."""
    if setup(D) not in ("none", "broken"):
        return
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))       # первому процессу контейнера «по умолчанию» — не слышать
    while True:
        time.sleep(RETRY)
        if os.path.exists(os.path.join(D, GUARD)) and setup(D) not in ("none", "broken"):
            return


def main(argv=None) -> int:
    _until_guarded()
    drop_privileges(UID)
    os.execv(sys.executable, [sys.executable, "-m", "app.socksinput", "--conf", os.path.join(D, "input.json"),
                              "--ctl", os.path.join(D, "ctl.sock"), "--log", os.path.join(D, "socks.log")])
    return 1


if __name__ == "__main__":
    sys.exit(main())

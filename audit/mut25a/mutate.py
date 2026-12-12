"""Сетевые поломки части 1 этапа 2.5 (временная ветка): поломка по имени — замена ровно одного куска."""
import sys

COMMON_HC = ("Dockerfile", 'STOPSIGNAL SIGTERM\n',
             'STOPSIGNAL SIGTERM\nHEALTHCHECK --interval=30s --timeout=5s --start-period=120s CMD ["python3", "-m", "app.health"]\n')
COMMON_VOL = ("Dockerfile", 'STOPSIGNAL SIGTERM\n', 'VOLUME ["/data"]\nSTOPSIGNAL SIGTERM\n')
M = {
    "none": [],
    # вход WireGuard без своей точки входа — на одном образе запускается панель, а не сервер
    "wg-noentry": [("app/wginput.py", '        "Entrypoint": ["dumb-init", "/opt/amnezia/start.sh"], "Cmd": [], ', '        ')],
    # проверка здоровья в образе (как до этапа 2.5) и тело без Healthcheck NONE
    "hc-router": [COMMON_HC, ("app/routernet.py", '"Cmd": [], "Healthcheck": {"Test": ["NONE"]},\n        "Env": [f"AWGR_LINK_IP',
                                                  '"Cmd": [],\n        "Env": [f"AWGR_LINK_IP')],
    "hc-socks": [COMMON_HC, ("app/socksbox.py", '"app.socksstart"], "Cmd": [], "Healthcheck": {"Test": ["NONE"]},',
                                                '"app.socksstart"], "Cmd": [],')],
    # только образ с проверкой здоровья — тела её выключают: зелёный (второй слой держит)
    "hc-image": [COMMON_HC],
    # том в образе и удаление входа SOCKS5 без v=1 — тома остаются; только том в образе — строка «тома ушли» зелёная
    "vol-nov": [COMMON_VOL, ("app/socksbox.py", 'config.SOCKS_NAME)}?force=1&v=1"', 'config.SOCKS_NAME)}?force=1"')],
    "vol-image": [COMMON_VOL],
}
name = sys.argv[1]
for f, old, new in M[name]:
    s = open(f, encoding="utf-8").read()
    assert s.count(old) == 1, (name, f, s.count(old))
    open(f, "w", encoding="utf-8").write(s.replace(old, new))
print("mutation", name, "applied")

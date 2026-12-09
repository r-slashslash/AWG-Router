"""Стенд части 2б: «поздняя» плохая панель (образ panellate). Работает как настоящая — проход движка переводит вход
AmneziaWG на маршрутизатор и создаёт вход WireGuard, — но через LATE секунд падает, не написав data/status.json:
установщик через 5 минут считает её не запустившейся и возвращает прежнюю (с 1.26.0 — app.leave, потом router_down).
Прежняя «плохая» панель (CMD «exit 1») не запускалась вовсе — вход WireGuard в этом пути не появлялся.
    python3 late.py <копия кода>/app/main.py"""
import sys

p = sys.argv[1]
t = open(p).read()
old = "    write_status()\n"
assert t.count(old) == 1, "write_status() not found once"
t = t.replace(old, "    time.sleep(int(os.environ.get('AWGR_LATE', '60')))\n    log.error('stand 2b: the late panel dies before status.json')\n    os._exit(1)\n")
open(p, "w").write(t)
print("patched", p)

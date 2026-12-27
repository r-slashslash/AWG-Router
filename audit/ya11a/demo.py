"""Стенд 11а: демо-панель из tools/screenshots/make.py (три сервера, клиент из трёх устройств), живёт, пока не остановят.
   demo.py <репозиторий> <порт> <папка данных> [empty]"""
import sys, os, time, signal, json, importlib.util
repo, port, data = sys.argv[1], int(sys.argv[2]), sys.argv[3]
empty = "empty" in sys.argv[4:]
spec = importlib.util.spec_from_file_location("mk", os.path.join(repo, "tools/screenshots/make.py"))
mk = importlib.util.module_from_spec(spec); spec.loader.exec_module(mk)
os.makedirs(data, exist_ok=True)
p = mk.Panel(data, port)
def bye(*a): p.stop(); sys.exit(0)
signal.signal(signal.SIGTERM, bye); signal.signal(signal.SIGINT, bye)
p.start()
if not empty and not os.path.exists(os.path.join(data, "ids.json")):
    ids = mk.build(mk.Api(p.url)); time.sleep(3); p.stop(); mk.write_traffic(data, ids); p.start()
    json.dump(ids, open(os.path.join(data, "ids.json"), "w"))
print("ready", p.url, flush=True)
while True: time.sleep(3600)

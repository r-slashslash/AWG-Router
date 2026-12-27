"""demo.py <папка кода> <порт> <имя> — демо-панель; адрес и пароль — в <имя>.json"""
import importlib.util, json, os, subprocess, sys, tempfile, time, urllib.request
R, port, name = sys.argv[1], int(sys.argv[2]), sys.argv[3]
sp = importlib.util.spec_from_file_location("mk", R + "/tools/screenshots/make.py"); mk = importlib.util.module_from_spec(sp); sp.loader.exec_module(mk)
d = tempfile.mkdtemp(prefix="mock51c-")
env = {**os.environ, "DRY_RUN": "1", "DATA_DIR": d, "PANEL_PORT": str(port), "PANEL_HOST": "0.0.0.0", "PANEL_PASSWORD": mk.PASSWORD, "TLS_MODE": "off", "PANEL_BASE_PATH": "/p", "PUBLIC_HOST": "203.0.113.5", "TZ": "UTC"}
p = subprocess.Popen([sys.executable, "/home/claude/mock/run.py", R], env=env, stdout=open(d + "/panel.log", "a"), stderr=subprocess.STDOUT, cwd=d)
url = f"http://127.0.0.1:{port}/p"
for _ in range(80):
    try: urllib.request.urlopen(url + "/", timeout=2); break
    except OSError: time.sleep(.4)
api = mk.Api(url); ids = mk.build(api, rules=False)
json.dump({"url": url, "pw": mk.PASSWORD, "de": ids["de"], "nl": ids["nl"], "us": ids["us"], "dir": d, "pk": ids["pk"], "pid": p.pid}, open(f"/home/claude/mock/{name}.json", "w"))
print("up", url, d, flush=True); p.wait()

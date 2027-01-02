"""ВРЕМЕННО, Я чат 4б: настоящий lego в образе панели и учётная запись, испорченная обрывом (Я4б.01).
   lego.py cut  — первая попытка оборвана (сервер ACME молчит, lego убит) | lego.py again <как испортить> — обычная попытка панели"""
import glob, os, subprocess, sys, time
sys.path.insert(0, "/opt/awg-router")
if not os.path.isdir("/opt/awg-router/app"):
    sys.path.insert(0, os.getcwd())
from app import config, tlsmgr  # noqa: E402
how = sys.argv[1]
acc = os.path.join(tlsmgr.ACME_DIR, "accounts")
files = lambda: {os.path.relpath(f, acc).replace(os.sep, "/"): os.path.getsize(f) for f in glob.glob(acc + "/**", recursive=True) if os.path.isfile(f)}  # noqa: E731
name = os.environ.get("NAME", "ya4b.example.test")
if how == "cut":
    p = subprocess.Popen(["lego", "run", "--accept-tos", "--path", tlsmgr.ACME_DIR, "--server", config.ACME_SERVER, "--key-type", "ec256", "--http", "--no-random-sleep", "--http.address", ":5002", "-d", name],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(6)
    p.kill(); p.wait()
    print("RESULT note the first try is cut off:", files())
    sys.exit(0)
if len(sys.argv) > 2:
    for f in glob.glob(acc + "/**", recursive=True):
        if os.path.isfile(f) and f.endswith(".key" if sys.argv[2] == "key" else ".json"):
            with open(f, "r+b") as h:
                h.truncate(os.path.getsize(f) // 2 if sys.argv[2] != "empty" else 0)
    for f in glob.glob(tlsmgr.ACME_DIR + "/certificates/*"):
        os.unlink(f)
print("RESULT note before:", files())
m = tlsmgr.TLSManager(lambda: name)
t = time.time()
ok = m._lego()
err = str(m.error or "")
print(f"RESULT {'PASS' if (ok if how == 'again' else 'accountDoesNotExist' not in err and any(k.endswith('.json') for k in files())) else 'FAIL'} [{' '.join(sys.argv[1:])}] the panel's next try: certificate {ok}, {round(time.time() - t, 1)}s, error {err[:300]!r}; files {files()}")

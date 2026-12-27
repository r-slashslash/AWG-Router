"""Г18: через сколько мс после запуска посредник переживает SIGHUP (до обработчика действие сигнала — смерть). early.py <код> <ядро> <занятых процессов на нём> [ign]"""
import json, os, signal, subprocess, sys, tempfile, time
root, core, busy, ign = sys.argv[1], sys.argv[2], int(sys.argv[3]), len(sys.argv) > 4
d = tempfile.mkdtemp(); cfg = f"{d}/sni.json"; json.dump({"listen": "127.0.0.1", "port": 18443, "clients": "10.8.1.0/24", "stats": f"{d}/st", "beat": f"{d}/beat", "lists": {}, "client_policy": {}, "policies": {}}, open(cfg, "w"))
argv = ["taskset", "-c", core, *(["sh", "-c", 'trap "" HUP; exec "$0" "$@"'] if ign else []), "python3", root + "/app/sniproxy.py", cfg]
b = [subprocess.Popen(["taskset", "-c", core, sys.executable, "-c", "while 1: pass"]) for _ in range(busy)]
def alive(ms):
    p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(ms / 1000); p.send_signal(signal.SIGHUP); time.sleep(1.2 + busy * .6); r = p.poll() is None; p.kill(); p.wait(); return r
try:
    out = {}
    for ms in ([5, 50, 200] if ign else [100, 200, 300, 400, 600, 800, 1000, 1400, 1800, 2400]):
        v = [alive(ms) for _ in range(5)]; out[ms] = sum(v)
        if all(v) and not ign: break
    print(f"занятых процессов {busy}{', SIGHUP не действует до обработчика' if ign else ''}: выжил из 5 через N мс:", out)
finally: [x.kill() for x in b]

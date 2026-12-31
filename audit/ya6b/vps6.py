"""Хвосты 6а на тестовом VPS (настоящая перезагрузка). Root. vps6.py prep1 | post1 | post2.
 prep1 — два клиента и «вор»: служба, которая с загрузки держит UDP-порты серверов THIEF секунд; post1 — после перезагрузки: что видно, пока порты заняты, и сами ли вернулись
 серверы; потом Jmax стирается со вкладки; post2 — после второй перезагрузки: встал ли AmneziaWG, вернулся ли с Jmax обратно."""
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__)); DVF = os.path.join(HERE, "..", "s32f", "dv.py")
STEP = sys.argv[1]; sys.argv = sys.argv[:1]
G = {"__name__": "dv", "__file__": os.path.abspath(DVF)}
exec(compile(open(DVF, encoding="utf-8").read(), DVF, "exec"), G)
globals().update({k: v for k, v in G.items() if not k.startswith("__")})
KEEP = "/opt/awgr25/ya6b.json"; THIEF = 420; UNITF = "/etc/systemd/system/ya6b-thief.service"
def up_s(): return round(float(open("/proc/uptime").read().split()[0]))
def who(port): return sorted({x.split('"')[1] for x in sh("ss", "-Hlunp", f"sport = :{port}", check=False).stdout.split("\n") if '"' in x})
def ports(): s = srv(); return {"awg": s["port"], "wg": s["wg"]["port"]}
def look(ps): h = head(); return {"up": {p: iup(p) for p in ps}, "holds": {p: who(n) for p, n in ps.items()}, "servers": h.get("servers"), "problem": h.get("problem") and h["problem"].get("$t") if isinstance(h.get("problem"), dict) else h.get("problem")}
def clients(tag):
    os.environ["CLI_KERNEL"] = "1" if os.path.isdir("/sys/module/amneziawg") else "0"        # панель могла отключить модуль (Я6а.17)
    G["T"].devs = {}; lay_net(); time.sleep(1); out = {}
    ks = json.load(open(KEEP))["keys"]; ds = []
    for p, k in ks.items():
        d = Dev(f"keep{p}{tag}", p); d.start(k); ds.append(d); G["T"].devs[d.tag] = d
    for d in ds: out[d.proto] = settle([d], D, 60)
    return out
try:
    if STEP == "prep1":
        ks = {p: api("POST", "users", {"name": f"Keep {p}", "proto": p})["public_key"] for p in ("awg", "wg")}
        ps = ports(); json.dump({"keys": ks, "ports": ps}, open(KEEP, "w")); os.chmod(KEEP, 0o600)
        res(all(v is not None for v in clients("a").values()), "two clients before the reboot", "")
        code = "import socket,time;s=[]\nfor p in (%d,%d):\n x=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);x.bind(('0.0.0.0',p));s.append(x)\ntime.sleep(%d)" % (ps["awg"], ps["wg"], THIEF)
        open("/opt/awgr25/thief.py", "w").write(code)
        open(UNITF, "w").write("[Unit]\nDefaultDependencies=no\nAfter=sysinit.target\nBefore=docker.service awg-quick@awg0.service awg-router-wg.service network-pre.target\n[Service]\nType=simple\nExecStart=/usr/bin/python3 -I /opt/awgr25/thief.py\n[Install]\nWantedBy=sysinit.target\n")
        sh("systemctl", "daemon-reload"); sh("systemctl", "enable", "ya6b-thief.service")
        note("the thief is ready for the next boot")
    elif STEP == "post1":
        k = json.load(open(KEEP)); ps = k["ports"]; t0 = time.time() - up_s(); last, rows, back = None, [], {}
        for _ in range(60):
            if api("GET", "state", quiet=True): break
            time.sleep(2)
        note(f"the first look {up_s()} s after the boot; the thief: {sh('systemctl', 'is-active', 'ya6b-thief.service', check=False).stdout.strip()}, holds {({p: who(n) for p, n in ps.items()})}")
        while up_s() < THIEF + 420 and len(back) < 2:
            x = look(ps); s = json.dumps(x, sort_keys=True)
            if s != last: rows.append((up_s(), x)); last = s
            if up_s() > THIEF:
                for p, n in ps.items():
                    if p not in back and iup(p) and "python3" not in who(n): back[p] = up_s()        # у модуля ядра порт — без программы
            time.sleep(3)
        for r in rows[:24]: note(f"+{r[0]}s {r[1]}")
        note(f"events {evs_of(t0)[:14]}")
        res(len(back) == 2, "the ports were taken from the boot, the thief left — both servers are back by themselves", f"the thief left at about {THIEF}+ s of uptime, back at {back}")
        ev = evs_of(t0); busy = [x for x in ev if x[1] == "ev.server_start_failed"]
        res(len(busy) == 1 and "srv.port_busy" in str(busy[0]), "3a: the taken port is named, once", busy[:4])
        res(not any("kernel_disabled" in str(x[1]) for x in ev) and os.path.isdir("/sys/module/amneziawg") and who(ps["awg"]) == [] and iup("awg"),
            "3a: the kernel module is left alone, the server is on it again", f"holds {who(ps['awg'])}; events {[x[1] for x in ev]}")
        left = [r[0] for r in rows if "python3" not in str(r[1]["holds"])][:1]
        res(bool(left) and "awg" in back and back["awg"] - left[0] <= 20, "3a: AmneziaWG is back within seconds after the port is free", f"free at {left}, back {back}")
        sh("systemctl", "disable", "ya6b-thief.service", check=False); os.path.exists(UNITF) and os.remove(UNITF); sh("systemctl", "daemon-reload")
        if len(back) < 2:
            api("POST", "server/restart", {}, quiet=True); time.sleep(30); note(f"after the restart button: {look(ps)}")
        k["jmax"] = srv()["params"].get("Jmax"); json.dump(k, open(KEEP, "w"))
        try:
            note(f"the clients after the thief left: {clients('b')}; the engine {json.dumps((srv() or {}).get('engine'))[:200]}")
        except Exception as e:  # noqa: BLE001
            note(f"the clients after the thief left: not measured: {type(e).__name__} {mask(str(e))[:160]}")
        note(f"Jmax emptied on the tab: {put({'params': {'Jmax': ''}})[:2]}; now {look(ps)}")
    elif STEP == "post2":
        k = json.load(open(KEEP)); ps = k["ports"]; t0 = time.time() - up_s()
        while up_s() < 260: time.sleep(5)
        x = look(ps); res(x["up"]["awg"], "Jmax emptied and saved, then a real reboot: AmneziaWG is up", f"{up_s()} s after the boot: {x}; events {evc(t0)}")
        if not x["up"]["awg"]:
            t1 = time.time(); r = put({"params": {"Jmax": k["jmax"]}}); time.sleep(20); note(f"Jmax put back on the tab: {r[:2]}; {look(ps)}")
            if not iup("awg"):
                f = cfile("awg"); t = open(f).read()
                t = t if "Jmax" in t else t.replace("[Interface]\n", f"[Interface]\nJmax = {k['jmax']}\n", 1)
                wrote("awg", t); bounce("awg"); time.sleep(15); note(f"by hand in the file: {look(ps)}")
        res(all(v is not None for v in clients("c").values()), "both clients work at the end", head())
finally:
    if getattr(G["T"], "devs", None) is not None: clean()

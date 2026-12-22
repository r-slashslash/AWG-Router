"""Поломки сторожей части 4: каждая должна быть поймана юнит-тестами. mut.py [номера]"""
import os, shutil, subprocess, sys
SRC="/home/claude/awg-router"; D="/home/claude/work31i/mut"
T="app/engine/tunnels.py"; A="app/awgconf.py"; S="app/engine/server.py"; U="app/uninstall.py"; R="app/routernet.py"; J="app/static/js/server.js"; ST="app/api/state.py"
M=[
 ("plain: ключи интерфейса не смотрятся",A,"    if params:\n        return False\n    for k, v in peer:","    for k, v in peer:"),
 ("plain: AdvancedSecurity — обычный",A,'WG_PEER_KEYS = PEER_KEYS - {"advancedsecurity"}','WG_PEER_KEYS = PEER_KEYS'),
 ("plain: диапазон keepalive — обычный",A,"        if kl == \"persistentkeepalive\" and v and v.lower()","        if 0 and v and v.lower()"),
 ("tool_of — всегда awg",T,'return "wg" if getattr(r, "engine", None) == "wg" else "awg"','return "awg"'),
 ("_stop_awg роняет и WireGuard",T,'if r.kind != "socks5" and tool_of(r) == "awg":','if r.kind != "socks5":'),
 ("_stop_awg роняет и SOCKS5",T,'if r.kind != "socks5" and tool_of(r) == "awg":','if tool_of(r) == "awg":'),
 ("отказ link add не сбрасывает ответ ядра",T,'                    self._wg_kernel = ("", False)       # модуль','                    pass       # модуль'),
 ("setconf WireGuard — программой awg",T,'self._setconf(t, ifn, setconf, "wg")','self._setconf(t, ifn, setconf)'),
 ("сеть хоста — по awg0",T,'return bool(t.gone()) if t.kind == "host" else not t.is_up()','return not t.is_up()'),
 ("ядро без WireGuard — всё равно wg",T,'return "wg" if pc.plain and self.wg_kernel(t) else','return "wg" if pc.plain else'),
 ("обычный WireGuard — за движком сервера",T,'return "wg" if pc.plain and self.wg_kernel(t) else eng or self.exit_engine()','return eng or self.exit_engine()'),
 ("выход AmneziaWG — на WireGuard ядра",T,'return "wg" if pc.plain and self.wg_kernel(t) else','return "wg" if self.wg_kernel(t) else'),
 ("EXIT_ENGINE=go не про WireGuard",T,'        if config.EXIT_ENGINE == "go":\n            return False\n        if config.DRY_RUN:','        if config.DRY_RUN:'),
 ("проба прошлой панели не убрана",T,"        t.ns([\"ip\", \"link\", \"del\", WG_PROBE_IF], check=False)      # от панели","        # от панели"),
 ("проба остаётся",T,"        finally:\n            t.ns([\"ip\", \"link\", \"del\", WG_PROBE_IF], check=False)\n        self._wg_kernel","        finally:\n            pass\n        self._wg_kernel"),
 ("пропала сеть — «не умеет»",T,"            if self._net_lost(t):\n                raise system.SysError(msg_of(e)) from None\n            log.info(\"no WireGuard","            log.info(\"no WireGuard"),
 ("ядро спрашивают каждый проход",T,"        self._wg_kernel = (t.key, ok)\n        return ok","        return ok"),
 ("ответ ядра — не по цели",T,"if known[0] == t.key:","if known[0]:"),
 ("имя пробы — как у службы",T,'WG_PROBE_IF = "awgr-wgexit"','WG_PROBE_IF = "awgr-wgprobe"'),
 ("WireGuard ждёт сервер",T,'if wait_engine and pc.kind == "awg" and how != "wg"}','if wait_engine and pc.kind == "awg"}'),
 ("выходы на движке сервер не ждут",T,'waits = {uid for uid, (pc, _, how) in plan.items() if wait_engine and','waits = {uid for uid, (pc, _, how) in plan.items() if False and'),
 ("имена ждущих разбираются",T,"for uid in plan if uid not in waits}, now)","for uid in plan}, now)"),
 ("смена движка не перезапускает",T,'if r and pc.kind == "awg" and r.engine != how and alive:','if 0:'),
 ("движок сравнивают с движком сервера",T,'and r.engine != how and alive:','and r.engine != eng and alive:'),
 ("в общий вопрос — только awg",T,"for tool in sorted(tools, reverse=True):","for tool in [\"awg\"]:"),
 ("awg спрашивают, даже если таких нет",T,"for tool in sorted(tools, reverse=True):","for tool in (\"wg\", \"awg\"):"),
 ("awg — первым",T,"for tool in sorted(tools, reverse=True):","for tool in sorted(tools):"),
 ("срок «по одному» общий",T,'setattr(self, f"_{tool}_each_until", time.time() + AWG_ALL_RETRY)\n            return','self._awg_each_until = self._wg_each_until = time.time() + AWG_ALL_RETRY\n            return'),
 ("по одному — и туннели другой программы",T,' or tool_of(r) != tool:',':'),
 ("живость — программой awg",T,'p = t.ns([tool_of(r), "show", r.iface, "dump"]','p = t.ns(["awg", "show", r.iface, "dump"]'),
 ("рукопожатие — программой awg",T,'p = t.ns([tool_of(r), "show", r.iface, "latest-handshakes"]','p = t.ns(["awg", "show", r.iface, "latest-handshakes"]'),
 ("новый адрес — программой awg",T,'t.ns([tool_of(r), "set", r.iface','t.ns(["awg", "set", r.iface'),
 ("метка адреса подключения теряется",T,"        setconf = awgconf.with_fwmark(setconf, mark)\n        r.engine = engine","        r.engine = engine"),
 ("откат модуля роняет WireGuard",S,"        self._stop_awg()                       # туннели выходов на модуле держат его\n        try:","        self._stop_all()                       # туннели выходов на модуле держат его\n        try:"),
 ("кнопка движка роняет WireGuard",S,"                    self._stop_awg()                       # туннели","                    self._stop_all()                       # туннели"),
 ("панель не говорит, на чём WireGuard",ST,'"exits_wg": engine.wg_exits_engine(),','"exits_wg": None,'),
 ("«на чём» — и про выходы AmneziaWG",T,'if getattr(r, "plain", False)), None)','), None)'),
 ("удаление оставляет туннели",U,"        routernet.drop_tunnels(eng.target)\n","        pass\n"),
 ("сбой уборки туннелей валит удаление",U,"    except Exception as e:  # noqa: BLE001 — удаление идёт дальше\n        print(f\"Could not remove the tunnels","    except ZeroDivisionError as e:\n        print(f\"Could not remove the tunnels"),
 ("убираются все awgr…",R,"if n.startswith(config.IFACE_PREFIX) and n[len(config.IFACE_PREFIX):].isdigit():","if n.startswith(config.IFACE_PREFIX):"),
 ("сброс ядра — мимо выхода","app/nftgen.py","    if marks_of:\n","    if 0:\n"),
 ("сброс — по любому пакету","app/nftgen.py","meta mark 0x0 tcp flags & rst == rst ct state established ct reply","meta mark 0x0 ct state established ct reply"),
 ("и отказ панели клиенту","app/nftgen.py","rst == rst ct state established ct reply","rst == rst ct reply"),
 ("одинаковый адрес — последний выход","app/nftgen.py","sorted(late, reverse=True)","sorted(late)"),
 ("правила «до туннелей» адресов не знают","app/engine/routes.py","late=() if hold else self._tunnel_ips(st)","late=() if hold or sni_wait else self._tunnel_ips(st)"),
 ("файл «до панели» — с ними","app/engine/routes.py","late=() if hold else self._tunnel_ips(st)","late=self._tunnel_ips(st)"),
 ("адрес туннеля не передан","app/engine/__init__.py","[ip for _, ip in self._tunnel_ips(away)], timeout=3)","[], timeout=3)"),
 ("по адресу туннеля не смотрят","app/ctflush.py",' or (e.get("rdst") in nat and e["rdst"] != e["src"])]',']'),
 ("по адресу — и без подмены","app/ctflush.py",' and e["rdst"] != e["src"])]',')]'),
 ("адреса не доходят до программы","app/ctflush.py",'through(todo, job["marks"], job.get("nat") or ())','through(todo, job["marks"])'),
 ("откат: строки INPUT остаются","app/engine/sox.py","    own_input_drop(t)\n","    pass\n"),
 ("откат: и строки awg0","app/engine/sox.py","for ifn in (config.WG_IFACE, config.SOCKS_IFACE)\n","for ifn in ('awg0', config.WG_IFACE, config.SOCKS_IFACE)\n"),
 ("откат: без порта посредника","app/engine/sox.py",', ("tcp", int(config.SNI_PROXY_PORT)))\n',')\n'),
 ("оболочка: строки INPUT остаются","install.sh",'    for i in awgw0 awgs0; do\n      for r in "udp 53"','    for i in; do\n      for r in "udp 53"'),
 ("строка WireGuard — всегда",J,"${E.exits_wg ? `<div>","${1 ? `<div>"),
 ("вид движка WireGuard не назван",J,'e === "wg" ? esc(t("eng.wg_kernel")) : ',''),
 ("строка WireGuard — по движку AmneziaWG",J,"exitEngine(E.exits_wg)","exitEngine(E.exits_now)"),
]
TESTS="tests.test_v127_s31i tests.test_v127_texts tests.test_v127_s31h"
env=dict(os.environ,AWGR_PREV_SRC="/tmp/v1260")
only={int(x) for x in sys.argv[1:]}
bad=[]
for n,(name,f,old,new) in enumerate(M,1):
    if only and n not in only: continue
    shutil.rmtree(D,ignore_errors=True); shutil.copytree(SRC,D,ignore=shutil.ignore_patterns(".git","node_modules","__pycache__"))
    p=os.path.join(D,f); s=open(p,encoding="utf-8").read()
    c=s.count(old)
    if c!=1: print(f"{n:2} ?? {name}: {c} раз"); bad.append(n); continue
    open(p,"w",encoding="utf-8").write(s.replace(old,new))
    r=subprocess.run(["python3","-m","unittest",*TESTS.split()],cwd=D,env=env,capture_output=True,text=True,timeout=600)
    last=r.stderr.strip().splitlines()[-1]
    names=[l.split()[1] for l in r.stderr.splitlines() if l.startswith(("FAIL:","ERROR:"))]
    print(f"{n:2} {'поймана' if r.returncode else 'НЕ ПОЙМАНА'} {name}: {last} {names[:3]}",flush=True)
    if not r.returncode: bad.append(n)
print("не пойманы:",bad)

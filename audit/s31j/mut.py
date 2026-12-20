"""Поломки сторожей части 5а: каждая должна быть поймана юнит-тестами. mut.py [номера]"""
import os, shutil, subprocess, sys
SRC="/home/claude/awg-router"; D="/home/claude/work31j/mut"
F="app/ctflush.py"; O="app/engine/roads.py"; T="app/engine/tunnels.py"; R="app/engine/routes.py"; A="app/engine/addrs.py"; E="app/engine/__init__.py"
J="app/static/js/addrs.js"; X="app/static/js/exits.js"; S="app/srcaddr.py"
M=[
 ("закрыто сейчас — тоже рвать",F,"        if way == KEEP:\n            continue\n","        if way == KEEP:\n            out.append(e); continue\n"),
 ("к самому серверу — рвать",F,"if ip in skip or e[\"rsrc\"] != e[\"dst\"]:","if e[\"rsrc\"] != e[\"dst\"]:"),
 ("посредник и свой DNS — рвать",F,"if ip in skip or e[\"rsrc\"] != e[\"dst\"]:","if ip in skip:"),
 ("QUIC по имени — по правилам",F,"if e[\"mark\"] & QUIC_CT_BIT and mark in exits:","if 0:"),
 ("балансировка — без метки",F,"way = VIA + live.get(mark, way[len(BALANCED):])","way = VIA + way[len(BALANCED):]"),
 ("«Напрямую» с меткой выхода — живёт",F,"if mark in exits or (e[\"rdst\"] in tunnels","if (e[\"rdst\"] in tunnels"),
 ("«Напрямую» с адресом туннеля — живёт",F,"if mark in exits or (e[\"rdst\"] in tunnels and e[\"rdst\"] != e[\"src\"]):","if mark in exits:"),
 ("через выход — подмена не сверяется",F,"elif way is None or e[\"rdst\"] != (way[len(VIA):] or e[\"src\"]):","elif way is None:"),
 ("ответ без «gone»",F,'**({"gone": gone} if tell else {})','**{}'),
 ("проход не зовёт",E,"                self._road_drops(t, st)  ","                pass  "),
 ("резерв «Блокировать» — смена дороги",O,"ways = {k: was.get(k) if w == ctflush.KEEP else w for k, w in cur.items()}","ways = dict(cur)"),
 ("туннель ушёл — не замечено",O,"left = {m for m, a in had.items() if live.get(m) != a}","left = set()"),
 ("каждый проход",O,"        if not moved and not left:\n","        if 0:\n"),
 ("вернулся той же дорогой — не запомнено",O,"            self._road_was = ways, live         # вернулся","            # вернулся"),
 ("ошибка — записано как сделано",O,"        except ValueError:                      # не вышло","        except ValueError:\n            self._road_was = ways, live\n            # не вышло"),
 ("подключается — ждать нечего",O,"(to == u[\"num\"] or u[\"id\"] in wait)","(to == u[\"num\"])"),
 ("правила клиента не смотрятся",O,'{"rules": rules, "default": way(out, pol["balanced"])}','{"rules": [], "default": way(out, pol["balanced"])}'),
 ("правила по сайтам — как по адресам",O,"                 if not any(lid in dl for lid in r[\"lists\"])]","                 ]"),
 ("балансировка — как обычная дорога",O,'return "bal" + w if held and w.startswith(ctflush.VIA) else w','return w'),
 ("протокол клиента не смотрится",O,'ways.get((out[3:], pol["proto"]), ctflush.KEEP)','ways.get((out[3:], "awg"), ctflush.KEEP)'),
 ("посреднику не сказано",O,"        self._handler_drops(st, left, {uid for uid, _ in moved})\n","        pass\n"),
 ("посреднику — и про закрытый",O,'(u["id"] in moved or u["id"] in bal)','True'),
 ("посреднику — и про SOCKS5",O,"\n               and u[\"id\"] not in self.sox_runs()]","]"),
 ("пользователям SOCKS5 не сброшено",O,"        if users and was:\n","        if 0:\n"),
 ("сброшенные ctflush не переданы",O,'"skip": job["skip"]}, got.get("gone") or ())','"skip": job["skip"]})'),
 ("more не режется",R,"            conns += [list(x) for x in more if list(x) not in conns]\n",""),
 ("частный сервер — с меткой",O,"        if b == srcaddr.SYSTEM or self.exit_inside(u, spare):\n            return 0\n","        if b == srcaddr.SYSTEM:\n            return 0\n"),
 ("частный сервер — ждёт адреса",O,"        if b == srcaddr.SYSTEM or self.exit_inside(u, spare):\n            return True\n","        if b == srcaddr.SYSTEM:\n            return True\n"),
 ("имя не помнится",O,"or (getattr(self, \"_ep_ip\", None) or {}).get(host))",")"),
 ("запуск — метка остаётся",O,"            r.mark, r.conf_hash = 0, self.up_hash(pc, 0)\n","            pass\n"),
 ("запуск awg — со старой меткой",T,"setconf = awgconf.with_fwmark(setconf, r.mark)","setconf = awgconf.with_fwmark(setconf, mark)"),
 ("100.64/10 — не частная",S,', "100.64.0.0/10")',')'),
 ("переезд — без метки",O,'road = [] if mark == r.mark else ["fwmark", f"{mark:#x}"]','road = []'),
 ("переезд — отпечаток прежний",T,"                        r.conf_hash = self.up_hash(pc, mark)\n","                        pass\n"),
 ("переразбор — чужой туннель",T,"                    if self.rt.get(uid) is not r:\n                        return\n",""),
 ("прокси: новый адрес не записан",T,"                        r.socks_ip, r.mark, r.conf_hash = ip, mark, self.up_hash(pc, mark)\n","                        pass\n"),
 ("прокси: прежний ответ в силе",T,"                        self._socks_res.pop(uid, None)          # прежний","                        # прежний"),
 ("прокси: имя не переразбирается",T,"if res and not res[\"ok\"] and now - r.started >= RERESOLVE_AFTER and r.socks_ip:","if 0:"),
 ("прокси: лежит — раз в минуту",T,"(socks.CHECK_EVERY if res[\"ok\"] else socks.CHECK_DOWN)","socks.CHECK_EVERY"),
 ("порт: не работал никогда — сразу",O,"now - (PORT_EVERY if fell else 0), False","now - PORT_EVERY, False"),
 ("порт: упал — ждать",O,"now - (PORT_EVERY if fell else 0), False","now, False"),
 ("порт: каждый проход",O,"        if now - r.silent < PORT_EVERY:\n            return\n",""),
 ("порт: срок не сдвигается",O,"        r.silent = now\n        try:","        try:"),
 ("порт: ожил — срок прежний",O,"            r.silent = None\n            return\n","            return\n"),
 ("порт: событие каждый раз",O,"        if not r.port_said:\n            r.port_said = True\n            self.event","        if 1:\n            self.event"),
 ("порт: панель не зовёт",T,"                self._fresh_port(t, u, r, alive, bool(hs))","                pass"),
 ("порт: туннель не ответил — тоже",T,"if not config.DRY_RUN and (alive or peer):","if not config.DRY_RUN:"),
 ("Н9: «убран» — про любой",A,'"removed": bool(x.get("removed"))','"removed": True'),
 ("Н9: не отмечен",A,"                    rt[ip][\"removed\"] = True","                    pass"),
 ("Н9: снова стоит — отметка живёт",A,'                (rt.get(ip) or {}).pop("removed", None)\n',''),
 ("Н9: событие — «убран»",A,'Msg("ev.addr_bad" if ip in r["ours"] else "ev.addr_bad_here"','Msg("ev.addr_bad"'),
 ("Н10: проверка интернетом",A,"            if ip in in_ips and (ip in self._addr_inside or","            if 0 and (ip in self._addr_inside or"),
 ("Н10: и исходящий",A,"            if ip in in_ips and (ip in self._addr_inside or","            if (ip in self._addr_inside or"),
 ("Н10: пропал — панель ставит сама",A," or (ip not in host and (rt.get(ip) or {}).get(\"inside\"))):","):"),
 ("Н10: и свой адрес панели",A,' and ip not in r["ours"]}','}'),
 ("Н10: входящий стал исходящим — без проверки",A,' or (ip in out_ips and (x.get("face") or x.get("inside"))):',':'),
 ("строки: «убран» — всегда",J,'th(x.removed ? "addr.st_bad" : "addr.st_bad_here"','th("addr.st_bad"'),
 ("строки: подсказка исходящего — любому",J,"    privateIp(x.ip) ?","    1 ?"),
 ("строки: у выхода внутри — состояние адреса",J,'if (!u || u.inside) return "";','if (!u) return "";'),
 ("окно: подсказка не зависит от адреса",X,'$("#u-inside").hidden = !(','$("#u-inside").hidden = !('+"1 || "),
 ("выходы внутри — под своим адресом",A,"at = srcaddr.SYSTEM if self.exit_inside(x) else srcaddr.bind_of(st, x)","at = srcaddr.bind_of(st, x)"),
 ("вид выхода — не внутри","app/api/state.py",'"inside": engine.exit_inside(u),','"inside": False,'),
]
TESTS=["tests.test_v127_s31j","tests.test_v125 tests.test_v125_fix tests.test_v126_l"]
env=dict(os.environ,AWGR_PREV_SRC="/tmp/prev126")
only={int(x) for x in sys.argv[1:]}
bad=[]
for n,(name,f,old,new) in enumerate(M,1):
    if only and n not in only: continue
    shutil.rmtree(D,ignore_errors=True); shutil.copytree(SRC,D,ignore=shutil.ignore_patterns(".git","node_modules","__pycache__"))
    p=os.path.join(D,f); s=open(p,encoding="utf-8").read()
    c=s.count(old)
    if c!=1: print(f"{n:2} ?? {name}: {c} раз",flush=True); bad.append(n); continue
    open(p,"w",encoding="utf-8").write(s.replace(old,new))
    for tt in TESTS:
        r=subprocess.run(["python3","-m","unittest",*tt.split()],cwd=D,env=env,capture_output=True,text=True,timeout=900)
        if r.returncode: break
    last=r.stderr.strip().splitlines()[-1]
    names=[l.split()[1] for l in r.stderr.splitlines() if l.startswith(("FAIL:","ERROR:"))]
    print(f"{n:2} {'поймана' if r.returncode else 'НЕ ПОЙМАНА'} {name}: {last} {names[:3]}",flush=True)
    if not r.returncode: bad.append(n)
print("не пойманы:",bad)

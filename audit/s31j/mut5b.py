"""Поломки части 5б (запасной адрес). mut5b.py [номера]"""
import os, shutil, subprocess, sys
SRC="/home/claude/awg-router"; D="/home/claude/work31j/mutb"
P="app/engine/spare.py"; O="app/engine/roads.py"; R="app/engine/routes.py"; T="app/engine/tunnels.py"; C="app/awgconf.py"; K="app/checks.py"; E="app/engine/__init__.py"
M=[
 ("ответ на вопрос — не жизнь",P,"        if answered or 0 <= self.rx < rx:\n","        if 0 <= self.rx < rx:\n"),
 ("приём — не жизнь",P,"        if answered or 0 <= self.rx < rx:\n","        if answered:\n"),
 ("отправка без ответа не замечена",P,"        elif self.asked is None and 0 <= self.tx < tx:\n            self.asked = now\n",""),
 ("известно, что отвечают, — не помнится",P,"        self.known = self.known or answered\n",""),
 ("тихий выход не спрашивают",P,"            return now - max(self.heard if self.known else 0, self.said) >= QUIET\n","            return False\n"),
 ("тихий выход — каждый взгляд",P,"            return now - max(self.heard if self.known else 0, self.said) >= QUIET\n","            return True\n"),
 ("под нагрузкой не узнать, отвечают ли",P,"self.heard if self.known else 0, self.said","self.heard, self.said"),
 ("давно молчит — каждый взгляд",P,"        return self.asks < 2 * TRY or now - self.said >= QUIET\n","        return True\n"),
 ("молчит — без своих вопросов",P,"        if self.asked is None or self.asks < ASKS:","        if self.asked is None:"),
 ("неизвестный — сразу 2 с",P," else SILENT if self.known else SLOW"," else SILENT"),
 ("новой дороге — 2 с",P,"(BACK_TRY if self.trial else TRY) if self.trying","BACK_TRY if self.trying"),
 ("проба основной — 10 с",P,"(BACK_TRY if self.trial else TRY) if self.trying","TRY if self.trying"),
 ("основную спрашивать всегда часто",P,"min(self.wait * 2, BACK_MAX) if self.trips and now - self.at < HELD else BACK","BACK"),
 ("и первый раз — реже",P,"if self.trips and now - self.at < HELD else BACK","if now - self.at < HELD else BACK"),
 ("долго держалась — всё равно реже",P,"if self.trips and now - self.at < HELD else BACK","if self.trips else BACK"),
 ("неудачная проба — срок прежний",P,"            self.wait, self.back_at, self.lost = min(self.wait * 2, BACK_MAX), now, now\n","            self.back_at = self.lost = now\n"),
 ("предела сроку нет",P,"            self.wait, self.back_at, self.lost = min(self.wait * 2, BACK_MAX), now, now\n","            self.wait, self.back_at, self.lost = self.wait * 2, now, now\n"),
 ("вопросы старой дороги в счёт новой",P,"        self.asked, self.asks, self.said = now, 0, 0.0\n\n    def settled","        pass\n\n    def settled"),
 ("сказать и о прежнем",P,"        if self.told == self.spare:\n            return\n",""),
 ("после перезагрузки — сразу",P,"self.spare and now - self.lost > 2 * TRY","False"),
 ("…и основную не спросить",P,"        if late:\n            self.back_at = now - self.wait + LATE / 3\n",""),
 ("сказать, пока дорога не отвечает",P,"        self.flips, self.holds_at, self.tell_at = 0, None, None\n","        self.flips, self.holds_at = 0, None\n"),
 ("сказать дважды",P,"        self.told, self.tell_at = self.spare, None\n","        self.tell_at = None\n"),
 ("смотреть и за SOCKS5",P,'and r.kind != "socks5"\n','and 1\n'),
 ("поле очистили — забыть",P,"(u.get(\"spare\") or self.on_spare(u))","u.get(\"spare\")"),
 ("поле очистили — остаться",P,"        if road.spare and not u.get(\"spare\"):\n            self._spare_move(t, st, u, r, now, False)\n        elif","        if"),
 ("вписали другой — остаться",P,"        elif road.spare and road.text != u[\"spare\"]:\n            self._spare_move(t, st, u, r, now, True)\n",""),
 ("исходящий адрес дороги не смотрится",P,"        elif not self.road_ok(st, u, road.spare) and self.road_ok(st, u, there):      # исходящий адрес этой дороги перестал работать\n            self._spare_move(t, st, u, r, now, there)\n",""),
 ("уйти на дорогу без адреса",P,"            if not addr or not self.road_ok(st, u, spare):","            if not addr:"),
 ("нет дороги — каждый взгляд",P,"            if spare == r.road.spare:\n                r.road.moved(now, spare, r.road.addr)\n","            pass\n"),
 ("тот же адрес — запасной",O," else two if two != (host, port) else (\"\", \"\")"," else two"),
 ("откат адреса не замечен",P,"            if self._spare_holds(t, u, r, now):\n                road.settled(now)\n","            if 1:\n                road.settled(now)\n"),
 ("позже не проверяется",P,"            road.holds_at = None if self._spare_holds(t, u, r, now) or road.flips >= FLIPS else now + HOLDS\n","            road.holds_at = None\n"),
 ("основная не слышит — проба без конца",P,"            elif road.flips >= FLIPS and road.trial:","            elif 0:"),
 ("сам WireGuard не спрошен",P,"        elif road.silent(now) and not self._spare_peer(t, r, now):","        elif road.silent(now):"),
 ("…спрошен и тогда, когда отвечали",P,"if road.known or r.engine","if r.engine"),
 ("…спрошен и у туннеля в ядре",P,' or r.engine != "go" or (rx',' or (rx'),
 ("…и прежнее — за ответ",P,"[1]) <= road.peer_rx:","[1]) <= 0:"),
 ("…ответил — а дорога всё молчит",P,"        if road.trying:\n            road.alive(now)\n        else:","        if 1:"),
 ("…ответил — ждать 15 с заново",P,"            road.asked = now - SLOW + WG_ANSWER\n","            road.alive(now)\n"),
 ("спрашивать одного",P,"others[road.turn % len(others)]","others[road.asks % len(others)]"),
 ("кто ответил — не помнится",P,"        road.good = got[-1][1] if got else road.good\n",""),
 ("спрашивать только его",P,"        if not to or road.asks % 2:","        if not to:"),
 ("отпечаток — по запасной",P,"        if not spare:\n            r.conf_hash","        if 1:\n            r.conf_hash"),
 ("отпечаток основной не обновлён",P,"            r.conf_hash = self.up_hash(pc, r.mark)      # имя","            pass      # имя"),
 ("метка запасной — как у основной",P,"addr, self.road_mark(st, u, spare))","addr, self.road_mark(st, u, False))"),
 ("на ping не смотреть",P,"            if ok or now - road.tried_at >= BACK_MAX:","            if 1:"),
 ("без ping не пробовать никогда",P,"            if ok or now - road.tried_at >= BACK_MAX:","            if ok:"),
 ("ответ ping — любой",P,' and data[-8:-6] == b"\\0\\0" and data[-4:-2] == b"\\x53\\x70" for',' for'),
 ("ответ ping — от кого угодно",P,"any(who == ip and data","any(data"),
 ("возврат — не проба",P,"            if ok or now - road.tried_at >= BACK_MAX:\n                self._spare_move(t, st, u, r, now, False, trial=True)","            if ok or now - road.tried_at >= BACK_MAX:\n                self._spare_move(t, st, u, r, now, False)"),
 ("вопрос — без метки выхода",P,"sock_in(t.pid, socket.SOCK_DGRAM, 0, nftgen.mark_for(r.num))","sock_in(t.pid, socket.SOCK_DGRAM, 0, 0)"),
 ("сокет не закрыт",T,"            r.road.close()\n","            pass\n"),
 ("прежний переразбор — и у них",T,' or u.get("spare"):     # с запасным',':     # с запасным'),
 ("выход — по основной дороге всегда",R,"return self.road_ok(st, u, self.on_spare(u))","return self.road_ok(st, u, False)"),
 ("запуск — с меткой текущей дороги",R,"        return self.road_mark(st, u, False)\n","        return self.road_mark(st, u, self.on_spare(u))\n"),
 ("имя — каждый взгляд",O,"if clock() - asked.get(host, -RERESOLVE_EVERY) >= RERESOLVE_EVERY:","if 1:"),
 ("порт запасного теряется",C,"    return host, str(int(own)) if own else port\n","    return host, port\n"),
 ("порт не проверен",C," or own is not None and not (own.isascii() and own.isdigit() and 1 <= int(own) <= 65535):",":"),
 ("у SOCKS5 — тоже",K,'    if v in (None, "") or pc.kind != "awg":','    if v in (None, ""):'),
 ("проход не записывает",E,"            self._spare_note(st)                #","            #"),
 ("присмотр не запущен",E,"            threading.Thread(target=self._watch_spare, name=\"exit-spare\", daemon=True).start()     #","            #"),
 ("копия теряет поле","app/api/backup.py",'            e["spare"] = s\n','            pass\n'),
 ("карточка — всегда основной","app/static/js/core.js","return (u.enabled && h.spare && h.endpoint) || u.endpoint","return u.endpoint"),
 ("карточка — и у выключенного","app/static/js/core.js","return (u.enabled && h.spare","return (h.spare"),
 ("окно: поле у SOCKS5","app/static/js/exits.js",'$("#u-sparef").hidden = socks;','$("#u-sparef").hidden = false;'),
 ("окно: SOCKS5 шлёт поле","app/static/js/exits.js",'spare: kind === "socks5" ? "" : ','spare: '),
 ("подсказка при запасном снаружи","app/static/js/exits.js"," || !!(spare && !privateIp(spare));",";"),
 ("в данных нет «на запасном»",T,' "spare": self.on_spare(u),',''),
 ("телеграм молчит","app/notify.py",'    "ev.exit_spare": ("exit", "exit_spare"),','    '),
]
TESTS=["tests.test_v127_s31k","tests.test_v127_s31j tests.test_rules tests.test_v127_s31i"]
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

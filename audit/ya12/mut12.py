"""Держит ли тест: по одной поломке на защиту части 12 (что обходится дорого и чего нельзя делать каждый раз). python3 -I mut12.py <код> <потоков> <файл итога> [имена…] [--all] [--rest]"""
import collections, concurrent.futures as cf, os, shutil, subprocess, sys, tempfile
CODE, J, OUT = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SHARD = next((tuple(map(int, a[8:].split("/"))) for a in sys.argv if a.startswith("--shard=")), (0, 1)); REST = [a for a in sys.argv[4:] if a != "--all" and not a.startswith("--shard=")]; ALL = "--all" in sys.argv; ONLY = set(REST) - {"--rest", "--places", "--apply"}
ST,W,E,TR,CO,H,TU,R,SP,B,CR,SV,IN="app/api/state.py","app/web.py","app/engine/__init__.py","app/traffic.py","app/engine/common.py","app/hostnet.py","app/engine/tunnels.py","app/engine/routes.py","app/engine/speed.py","app/balance.py","app/static/js/core.js","app/engine/server.py","app/engine/inports.py"
M=[
 ("КОНТРОЛЬ",CO,'LOG_MAX, LOG_KEEP = 5 * 2**20, 2**20','LOG_MAX, LOG_KEEP  = 5 * 2**20, 2**20'),
 # --- ответ браузеру
 ("st-last",ST,'last = out["engine"].pop("last_reconcile")','last = out["engine"].get("last_reconcile")'),
 ("st-same",ST,'    if seen and seen == out["tag"]:','    if False:'),
 ("st-same-any",ST,'    if seen and seen == out["tag"]:','    if seen:'),
 ("st-same-vol",ST,'return {"same": True, "tag": out["tag"], "last_reconcile": last, **vol}','return {"same": True, "tag": out["tag"], "last_reconcile": last}'),
 ("st-speeds",ST,'if _header(req, "X-Speeds") == "1" else {}','if True else {}'),
 ("st-hist",ST,'groups.view(st, engine.traffic, cid, history=False, pks=pks)','groups.view(st, engine.traffic, cid, history=True, pks=pks)'),
 ("st-rules",ST,'               if cp.get("rules_mode") == "custom" else {}),','               if True else {}),'),
 ("st-events",ST,'engine.events[-40:][::-1]','engine.events[::-1]'),
 ("st-groups",ST,' if st.get("groups") else {}),',' if True else {}),'),
 # --- веб-сервер
 ("w-gz",W,'if len(body) >= GZIP_MIN and ctype.startswith(GZIP_TYPES) \\\n','if False and ctype.startswith(GZIP_TYPES) \\\n'),
 ("w-gz-min",W,'if len(body) >= GZIP_MIN and','if'),
 ("w-gz-cache",W,'    if hit and hit[0] == etag:\n        return hit[1]\n    z =','    z ='),
 ("w-304",W,'if self.headers.get("If-None-Match") == etag:','if False:'),
 ("w-keep",W,'IMMUTABLE if keep else "no-cache"','"no-cache"'),
 ("w-keep-old",W,'keep=bool(tagged) and tagged.group(1) == app.static_tag()','keep=bool(tagged)'),
 ("w-http10",W,'protocol_version = "HTTP/1.1"','protocol_version = "HTTP/1.0"'),
 ("w-nagle",W,'disable_nagle_algorithm = True','disable_nagle_algorithm = False'),
 ("w-idle",W,'settimeout(KEEP_IDLE if self.served else IDLE_TIMEOUT)','settimeout(IDLE_TIMEOUT)'),
 ("w-crowd",W,'if not self.close_connection and crowded and crowded(client_key(self.client_address[0])):','if False:'),
 ("w-tagttl",W,'if hit and now - hit[0] < STATIC_TAG_TTL:','if False:'),
 ("w-skip",W,'got = h.rfile.read(min(n, 65536))','got = h.rfile.read(n)'),
 # --- тревоги памяти и процессора
 ("e-res-hold",E,'if not s["alert"] and now - s["since"] >= RES_ALERT_SECS:','if not s["alert"]:'),
 ("e-res-once",E,'if not s["alert"] and now - s["since"] >= RES_ALERT_SECS:','if now - s["since"] >= RES_ALERT_SECS:'),
 ("e-res-since",E,'                s["since"] = None\n                if s["alert"]','                if s["alert"]'),
 ("e-res-swing",E,'if s["alert"] and v < lo:','if s["alert"]:'),
 ("e-res-ok",E,'                    s["alert"] = False\n                    self.event("info", Msg(f"ev.{kind}_ok", pct=round(v)))','                    s["alert"] = False'),
 ("e-res-none",E,'            if v is None:\n                continue\n            s = self._res','            s = self._res'),
 ("h-avail",H,'return vals["MemTotal"] - vals["MemAvailable"], vals["MemTotal"]','return vals["MemTotal"], vals["MemTotal"]'),
 ("h-iowait",H,'return sum(v[:8]), v[3] + v[4]','return sum(v[:8]), v[3]'),
 ("h-guest",H,'return sum(v[:8]), v[3] + v[4]','return sum(v), v[3] + v[4]'),
 ("h-gap",H,'if now - self._at < self.MIN_GAP and self._pct is not None:','if False:'),
 ("h-ct-more",H,'    if now >= need:\n        return True','    if False:\n        return True'),
 ("h-ct-buckets",H,'for name in ("nf_conntrack_max", "nf_conntrack_buckets"):','for name in ("nf_conntrack_max",):'),
 # --- проход
 ("e-apply",E,'if h != self.applied_hash or not present:','if True:'),
 ("e-memo",E,'self._pol_memo = {"st": st, "tid": threading.get_ident(), "v": {}}','self._pol_memo = None'),
 ("e-memo-stale",E,'            self._pol_memo = None\n            self._save_hold(t, st)','            self._save_hold(t, st)'),
 ("e-cidrs",E,'        if c and c[0] == m:\n            return c[1]\n',''),
 ("e-cidrs-stale",E,'if c and c[0] == m:','if c:'),
 ("e-natwatch",E,'        if now < getattr(self, "_nat_watch_at", 0.0):\n            return\n',''),
 ("e-manual",E,'                if l["kind"] == "manual" and l.get("updated"):\n                    continue\n',''),
 ("e-age",E,'                if age < period and os.path.exists(path):\n                    continue\n',''),
 ("e-err",E,'                if l.get("error") and since_check < 900:\n                    continue\n',''),
 ("e-busy",E,'        ids = [i for i in ids if i not in self.lists_busy]\n        if not ids:\n            return\n        self.lists_busy.update(ids)','        self.lists_busy.update(ids)'),
 ("e-events",E,'self.events[:] = self.events[-100:]','pass'),
 ("e-ct-once",E,'if not config.DRY_RUN and not getattr(self, "_ct_ok", False):','if not config.DRY_RUN:'),
 ("e-docker-pause",E,'pause = 5 if time.time() - t0 > 60 else min(pause * 2, 300)','pause = 5'),
 ("r-memo-thread",R,'and memo["tid"] == threading.get_ident() \\\n','\\\n'),
 ("r-memo-key",R,'key = (labels, self.limits_on())','key = labels'),
 ("r-routes",R,'or now - getattr(self, "_routes_at", 0) >= ROUTES_EVERY','or True'),
 ("r-routes-never",R,'or now - getattr(self, "_routes_at", 0) >= ROUTES_EVERY',''),
 ("r-dock",R,'if got is None or now - got[0] >= self.DOCKER_NETS_EVERY:','if True:'),
 ("r-used",R,'lst = {lid: self._cidrs(lid) for lid in used}','lst = {l["id"]: self._cidrs(l["id"]) for l in st["lists"]}'),
 ("v-hold",SV,'        if key == self._hold_key:\n            return\n        try:\n            path = self._hold_path(t)','        try:\n            path = self._hold_path(t)'),
 ("i-facts",IN,'if not fresh and got and time.time() - got[2] < FACTS_AGE:','if False:'),
 ("i-engine",IN,'or time.time() - at >= ENGINE_AGE:','or True:'),
 ("u-engine",TU,'now - self._srv_engine_at[1] >= SERVER_ENGINE_EVERY','True'),
 ("u-parsed",TU,'            if len(self._parsed) >= self.PARSED_MAX:\n                self._parsed = {}       # каждая правка конфига выхода добавляла запись навсегда\n',''),
 ("u-parsed-cache",TU,'        if h not in self._parsed:','        if True:'),
 # --- скорость «сейчас»
 ("u-speed-every",TU,'if s["busy"] or now - s["at"] < CLIENT_SPEED_EVERY:','if s["busy"]:'),
 ("u-speed-busy",TU,'if s["busy"] or now - s["at"] < CLIENT_SPEED_EVERY:','if now - s["at"] < CLIENT_SPEED_EVERY:'),
 ("u-speed-gap",TU,'and 0 < now - prev[0] <= CLIENT_SPEED_GAP:','and 0 < now - prev[0]:'),
 ("u-speed-wait",TU,'        th.join(CLIENT_SPEED_WAIT)','        th.join()'),
 ("u-speed-pause",TU,'                s["at"] = time.time() + CLIENT_SPEED_PAUSE - CLIENT_SPEED_EVERY\n',''),
 # --- учёт
 ("t-same",TR,'                if cur == last:\n                    continue            # ничего не изменилось: файл не переписывать (раньше — каждую минуту)\n',''),
 ("t-every",TR,'                self._add_total(d, delta, mk)\n        if self._dirty and now - self._saved >= SAVE_EVERY:','                self._add_total(d, delta, mk)\n        if self._dirty:'),
 ("t-every-outs",TR,'                self.acct_synced = True\n                self._dirty = True\n        if self._dirty and now - self._saved >= SAVE_EVERY:','                self.acct_synced = True\n                self._dirty = True\n        if self._dirty:'),
 ("t-dirty",TR,'            if not self._dirty:\n                return\n            tmp','            tmp'),
 ("t-trim",TR,'    if len(months) > KEEP_MONTHS:','    if False:'),
 ("t-rulekeep",TR,'            for old in sorted(br)[:-RULE_KEEP]:\n                br.pop(old, None)\n',''),
 ("t-seen",TR,'            if seen != self.acct or not self.acct_synced:','            if True:'),
 # --- журналы, очереди
 ("c-trim",CO,'        if os.path.getsize(path) <= LOG_MAX:','        if True:'),
 ("c-beat-hang",CO,'        time.sleep(1.5)\n','        '+'pass\n'),
 ("s-same",SP,'            if dev in ours and self._shape.get(dev) == h:\n                continue\n',''),
 ("s-retry",SP,'and now < self._shape_retry:\n            return','and False:\n            return'),
 ("s-none",SP,'        if not roots and self._shape_key == t.key and not self._shape:','        if False:'),
 ("s-ing",SP,'            if src in ing and self._shape.get(k) == ifb:\n                continue\n',''),
 # --- браузер
 ("j-hidden",CR,'    if (!document.hidden) await refresh(true);','    await refresh(true);'),
 ("j-busy",CR,'Math.max(POLL_MS, renderCost * POLL_BUSY)','POLL_MS'),
]
FIRST = "v123 v121e v121f v121g v122 v124_rules v125_fix v126_l ch6 s31d s32e core list_texts s32b s31c s31i s31f presets p4 p2 router ts sh3 v120b v120c v112 v113 v119 s32c s32d s32e s32f s32g s31m p3 yu1 yu2 yu3 yu4 ch5b ch7 ch7b ch8 p1 wg wg2 socks2 f tg texts".split()+"v123 v121e v121f v121g v122 v124_rules v125_fix v126_l core list_texts v120b v120c v112 v113 v119 v1231 v125_z rules core checks cps exit_traffic qr shaping v119 v121d v121e v121g v122 v123 v124 v125 v126_l v126_l2 v126_l3 v126_t v126_u old_files".split()
files = []
for t in FIRST:
    for f in (f"tests/test_v127_{t}.py", f"tests/test_{t}.py"):
        if os.path.exists(f"{CODE}/{f}") and f not in files: files.append(f)
if "--rest" in REST: files = sorted(f"tests/{x}" for x in os.listdir(f"{CODE}/tests") if x.startswith("test_") and x.endswith(".py") and f"tests/{x}" not in files); REST.remove("--rest"); ONLY = set(REST)
if ALL:
    files += sorted(f"tests/{x}" for x in os.listdir(f"{CODE}/tests") if x.startswith("test_") and x.endswith(".py") and f"tests/{x}" not in files)
KILL = collections.Counter()
def one(m):
    name, f, old, new = m
    src = open(f"{CODE}/{f}", encoding="utf-8").read()
    if src.count(old) != 1: return name, f, f"ОШИБКА: место встречается {src.count(old)} раз", ""
    d = tempfile.mkdtemp(prefix="mut-"); os.chmod(d, 0o755)
    try:
        c = d + "/c"
        shutil.copytree(CODE, c, ignore=shutil.ignore_patterns(".git", "audit"), symlinks=True)
        open(f"{c}/{f}", "w", encoding="utf-8").write(src.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "py_compile", f"{c}/{f}"] if f.endswith(".py") else ["node", "--check", f"{c}/{f}"] if f.endswith(".js") else ["bash", "-n", f"{c}/{f}"], capture_output=True, text=True)
        if r.returncode: return name, f, "ОШИБКА: не собирается", r.stderr[-200:].replace("\n", " ")
        for t in sorted(files, key=lambda t: (-KILL[t], files.index(t))):
            env = {**os.environ, "AWGR_PREV_SRC": os.environ.get("PREV", "/home/claude/v126")}
            try: r = subprocess.run([sys.executable, "-m", "unittest", "-f", t.replace("/", ".")[:-3]], cwd=c, capture_output=True, text=True, timeout=600, env=env)
            except subprocess.TimeoutExpired: return name, f, "красный (не кончился)", t
            if r.returncode:
                w = [x for x in r.stderr.splitlines() if x.startswith(("FAIL:", "ERROR:"))]
                sure = True
                for where, want in ((c, True), (CODE, False)):       # не случайность ли: ещё раз на сломанном и на целом коде
                    try: rr = subprocess.run([sys.executable, "-m", "unittest", "-f", t.replace("/", ".")[:-3]], cwd=where, capture_output=True, text=True, timeout=600, env=env)
                    except subprocess.TimeoutExpired: sure = False; break
                    if bool(rr.returncode) != want: sure = False; break
                if not sure:
                    print(f"note mut {name}: {t} red not because of it: {w[:1]}", flush=True); continue
                KILL[t] += 1
                w = [x for x in r.stderr.splitlines() if x.startswith(("FAIL:", "ERROR:"))]
                return name, f, "красный", f"{t}: {w[0] if w else r.stderr[-150:]}".replace("\n", " ")
        return name, f, "ЗЕЛЁНЫЙ", f"{len(files)} файлов"
    finally: shutil.rmtree(d, ignore_errors=True)
if "--apply" in REST:       # поставить одну поломку прямо в код (сетевые тесты)
    for n, f, o, w in M:
        if n in ONLY:
            s = open(f"{CODE}/{f}", encoding="utf-8").read(); assert s.count(o) == 1, n
            open(f"{CODE}/{f}", "w", encoding="utf-8").write(s.replace(o, w)); print("applied", n, f)
    sys.exit()
if "--places" in REST:
    for n, f, o, w in M:
        c = open(f"{CODE}/{f}", encoding="utf-8").read().count(o)
        if c != 1: print(n, f, c)
    print(len(M), "поломок"); sys.exit()
DONE = {x.split("\t")[0] for x in open(OUT, encoding="utf-8")} if os.path.exists(OUT) else set()
todo = [m for i, m in enumerate([m for m in M if not ONLY or m[0] in ONLY]) if i % SHARD[1] == SHARD[0] and m[0] not in DONE]
with cf.ThreadPoolExecutor(J) as p, open(OUT, "a", encoding="utf-8") as o:
    for r in p.map(one, todo):
        print("\t".join(r), file=o, flush=True); print("RESULT mut\t" + "\t".join(r), flush=True)

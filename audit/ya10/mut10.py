"""Поломки защит области 10: каждая — одна замена; ловит ли её хоть один юнит-тест. python3 mut10.py <доля>/<всего> — сперва тесты области, выжившие — всеми тестами.
python3 mut10.py check — все замены находятся в коде ровно один раз."""
import os, re, shutil, subprocess, sys, time
W, A, O = "app/web.py", "app/api/auth.py", "app/totp.py"
T, C, F, N, B, D, P, K = "app/tlsmgr.py", "app/tlsconf.py", "app/webfront.py", "app/notify.py", "app/tgbot.py", "app/api/telegram.py", "app/panel.py", "app/checks.py"
M = [
 ("w-te", W, 'if self.headers.get("Transfer-Encoding"):', "if False:"),
 ("w-cl-digits", W, "if not (raw.isascii() and raw.isdigit()):", "if raw.startswith('-'):"),
 ("w-cl-max", W, "    if n > limit:\n", "    if False:\n"),
 ("w-drain", W, "                if self.body_read:\n                    return\n", "                return\n"),
 ("w-realpath", W, "found = p.startswith(root + os.sep) and os.path.isfile(p)", "found = os.path.isfile(p)"),
 ("w-public-files", W, "if mount is app.public_static and rel not in app.public_files:", "if False:"),
 ("w-csp", W, 'if ctype.startswith("text/html"):', "if False:"),
 ("w-xfo", W, 'self.send_header("X-Frame-Options", "DENY")', "pass"),
 ("w-nosniff", W, 'self.send_header("X-Content-Type-Options", "nosniff")', "pass"),
 ("w-referrer", W, 'self.send_header("Referrer-Policy", "no-referrer")', "pass"),
 ("w-nostore", W, '[("Cache-Control", "no-store"), *extra]', "[*extra]"),
 ("w-key6", W, 'f"{a}/64"', 'f"{a}/128"'),
 ("w-mapped", W, "        if a.ipv4_mapped:\n", "        if False:\n"),
 ("w-perip", W, "self._per_ip.get(ip, 0) >= MAX_PER_IP", "False"),
 ("w-pernet", W, "self._per_net.get(net, 0) >= MAX_PER_NET", "False"),
 ("w-reserve", W, "RESERVE if self._trusted.get(ip, 0) > time.time() else 0", "RESERVE"),
 ("w-trust", W, "if trust and req.authed:     # вход", "if trust:     # вход"),
 ("w-head-tls", W, "        self.arm(tls_sock, HEAD_DEADLINE)\n", ""),
 ("w-head-plain", W, "            self.arm(request, HEAD_DEADLINE)\n", ""),
 ("w-head-next", W, "_arm(self.server, self.connection, KEEP_IDLE + HEAD_DEADLINE)", "pass"),
 ("w-body", W, '(а не на одно чтение)."""\n    _arm(h.server, h.connection, BODY_DEADLINE)', '(а не на одно чтение)."""'),
 ("w-redirect", W, 'loc = f"https://{m.group(1)', 'loc = f"http://{m.group(1)'),
 ("w-httponly", W, '"HttpOnly", ', ""),
 ("w-samesite", W, '"SameSite=Strict"', '"SameSite=Lax"'),
 ("w-secure", W, '        if secure:\n', '        if False:\n'),
 ("w-507", W, "if e.errno == errno.ENOSPC:", "if False:"),
 ("w-dual", W, "IPV6_V6ONLY, 0)", "IPV6_V6ONLY, 1)"),
 ("a-empty", A, "    if not pw:\n        return False ", "    if False:\n        return False "),
 ("a-sig", A, "if not hmac.compare_digest(sig, _sign(exp + pw)):", "if False:"),
 ("a-ttl", A, "now < int(exp) <= now + SESSION_TTL", "now < int(exp)"),
 ("a-tag", A, " and pw == sec_tag()", ""),
 ("a-samesite", A, 'return site in ("same-origin", "none")', 'return site in ("same-origin", "none", "same-site")'),
 ("a-origin", A, '.rstrip("/").lower() == host', '.rstrip("/").lower() != ""'),
 ("a-json", A, 'ctype != "application/json":', "False:"),
 ("a-inflight", A, "len(recent) + _inflight.get(key, 0) >= limit", "len(recent) >= limit"),
 ("a-net48", A, '([("net:" + net, FAIL_NET_MAX)] if net else [])', "[]"),
 ("a-code-lock", A, "if _code_locked():", "if False:"),
 ("a-code-ip", A, '    _failed(ip, "err.wrong_code")\n\n\ndef _login', '    bad("err.wrong_code", 403)\n\n\ndef _login'),
 ("a-code-say", A, 'notifier.event("login", "login_code_wrong", cooldown=CODE_WINDOW, ip=ip)', "pass"),
 ("a-block-say", A, "if n == FAIL_MAX or nn == FAIL_NET_MAX:", "if False:"),
 ("a-enable-pw", A, '    if not check_password(str(body.get("password", ""))):\n        _failed(ip, "err.wrong_password")\n    p = dict', "    p = dict"),
 ("a-disable-code", A, '    if not totp.check_and_use(body.get("code")):\n        _failed', "    if False:\n        _failed"),
 ("a-change-cur", A, 'if not check_password(str(body.get("current", ""))):', "if False:"),
 ("a-logout", A, 'req.cookie(COOKIE, "", max_age=0', 'req.cookie("x", "", max_age=0'),
 ("a-loginbody", A, "req.json(limit=LOGIN_BODY)", "req.json()"),
 ("a-pwchanged-say", A, 'notifier.event("login", "pw_changed", cooldown=0, ip=ip)', "pass"),
 ("o-reuse", O, 'after=int(d.get("last_step", -1))', "after=-1"),
 ("o-window", O, "WINDOW = 1 ", "WINDOW = 200 "),
 ("o-step", O, '        d["last_step"] = st\n        save(d)\n', '        d["last_step"] = st\n'),
 ("m-soon", T, "if (self.expires or 0) - time.time() < 3 * 86400:", "if False:"),
 ("m-selfwait", T, "return 1800 ", "return 86400 "),
 ("m-onfail", T, "self.on_fail(self.expires)   # до конца", "pass   # до конца"),
 ("m-onfail-own", T, "self.on_fail(self.expires)   # certbot", "pass   # certbot"),
 ("m-lastself", T, "self._selfsigned()   # сертификат вот-вот", "pass   # сертификат вот-вот"),
 ("m-own-watch", T, 'if self._sig(cert, key) != self._custom_sig or self.active != "custom":', "if False:"),
 ("m-tls12", T, "ssl.TLSVersion.TLSv1_2", "ssl.TLSVersion.TLSv1"),
 ("m-cfenv", T, '"CF_DNS_API_TOKEN": token} if token else None', '"CF_DNS_API_TOKEN": token} if False else None'),
 ("m-force", T, 'cmd = cmd + ["--renew-force"]', "pass"),
 ("m-loop", T, '            except Exception as e:  # noqa: BLE001 — иначе поток', '            except KeyError as e:  # noqa: BLE001 — иначе поток'),
 ("m-name", T, "if host and not name_matches(names, host):", "if False:"),
 ("m-exp", T, "if exp < time.time() + 300:\n        return Msg", "if False:\n        return Msg"),
 ("m-profile", T, "if ACME_PROFILE and (not token or ACME_PROFILE_EXPLICIT):", "if False:"),
 ("m-keyfile", T, "os.chmod(tk, 0o600)", "pass"),
 ("m-busy80", T, "            if busy:\n", "            if False:\n"),
 ("m-startself", T, "                    self._selfsigned()\n            finally:", "                    pass\n            finally:"),
 ("c-600", C, "os.fchmod(fd, 0o600)", "os.fchmod(fd, 0o644)"),
 ("f-rollback-test", F, "    if t.returncode != 0:\n        _drop_files(web, keep)\n", "    if t.returncode != 0:\n"),
 ("f-rollback-reload", F, "    if r.returncode != 0:\n        _drop_files(web, keep)\n", "    if r.returncode != 0:\n"),
 ("f-selftest", F, "    if not ok:\n        _drop_files(web, keep)\n", "    if False:\n        _drop_files(web, keep)\n"),
 ("f-abslink", F, '            if target.startswith("/"):\n                out = []\n', ""),
 ("f-ro", F, 'if not m.get("RW", True):', "if False:"),
 ("f-lego", F, 'return [x for x in out if x["name"] != "lego"]', "return out"),
 ("f-dockerproxy", F, 'if first["name"] == "docker-proxy":', "if False:"),
 ("f-otherns", F, 'elif not _same_mnt(first["pid"]):', "elif False:"),
 ("p-direct", P, "engine.own_route(via, direct=False)", "engine.own_route(via)"),
 ("n-paths", N, 'if v != via and v != "direct"]', "if v != via]"),
 ("n-paths-refuse", N, "            if not e.net or e.code:\n                paths.ok(via, v)\n                raise\n", ""),
 ("n-age", N, "if ts and t - ts > self.MAX_AGE:", "if False:"),
 ("n-late", N, "if ts and t - ts > self.LATE_AFTER:", "if False:"),
 ("n-keep", N, "                if e.net:\n                    return False\n", ""),
 ("n-view", N, 'if k not in ("token", "backup_pw")}', 'if k not in ("backup_pw",)}'),
 ("n-migrate", N, 'if str(tg.get("chat_id") or "") != old:', "if False:"),
 ("n-report", N, '    def report(self, kind: str, build) -> bool:', '    def report(self, kind: str, build) -> bool:\n        return False\n\n    def _report_was(self, kind: str, build) -> bool:'),
 ("n-pair", N, "and not changed:", ":"),
 ("b-allowed", B, 'return str(chat.get("id")) == want', "return True"),
 ("b-at", B, 'if not want or not chat or want.startswith("@"):', "if not want or not chat:"),
 ("b-old", B, 'if m.get("date") and age > OLD:', "if False:"),
 ("b-skew", B, "age = time.time() - notify.clock_skew - ", "age = time.time() - "),
 ("b-isbot", B, '(m.get("from") or {}).get("is_bot") or not m.get("chat")', 'not m.get("chat")'),
 ("b-now", B, '        if x["id"] != who:\n', "        if False:\n"),
 ("b-ask", B, '> DELETE_ASK:', "> 10 ** 12:"),
 ("b-dev", B, 'if not dev or d.get("device") == dev["id"] else None', "if True else None"),
 ("b-every", B, "if now - self._client_t.get(cid, 0) < CLIENT_EVERY:", "if False:"),
 ("b-cfgevery", B, "if now - self._cfg_t.get((cid, dev), 0) < CFG_EVERY:", "if False:"),
 ("b-live", B, "            if not live:\n                continue\n", ""),
 ("b-samechat", B, 'and now["chat_id"] == c["chat_id"])', ")"),
 ("b-seen-links", B, 'if not ch or ch["id"] in (self._st.get("links") or {}):', "if not ch:"),
 ("b-seen-start", B, '        if cmd.split("@", 1)[0].lower() == "/start" and arg.strip():\n            return None\n', ""),
 ("b-600", B, "os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)", "os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)"),
 ("b-tell", B, "        if now - self._denied.get(cid, 0) < DENY_EVERY:\n            return False\n", ""),
 ("b-upask", B, "                self.ask_update(c, msg)\n            elif", "                self.do_update(c, msg)\n            elif"),
 ("b-dlask", B, "                self.ask_delete(c, arg, msg)\n", "                self.do_delete(c, arg)\n"),
 ("b-remind-off", B, "        if not clients_on(c):          # напоминания", "        if False:          # напоминания"),
 ("b-group", B, 'if m["chat"].get("type") != "private" and not self._to_me(m, text):', "if False:"),
 ("b-offset", B, '            self._st["offset"] = int(u.get("update_id", 0)) + 1\n            self._save()\n', '            self._st["offset"] = int(u.get("update_id", 0)) + 1\n'),
 ("b-newbot", B, '                self._st["offset"] = 0\n', "                pass\n"),
 ("b-hook", B, 'if "webhook" in str(e).lower() and self._drop_webhook(c):', "if False:"),
 ("b-bkfail", B, 'raise BotError("bk_fail", error=self._err(e, c["lang"])) from None', "pass"),
 ("d-code", D, "return ch if ch and has(notify.text_of(u)) else None", "return ch"),
 ("d-seen", D, "ch = bot._seen(u) ", "ch = notify.chat_of(u) "),
 ("d-two", D, "if len(found) > 1:", "if False:"),
 ("d-ttl", D, "or now > until or", "or"),
 ("d-at", D, 'if c["control"] and c["chat_id"].startswith("@"):', "if False:"),
 ("d-need", D, 'if c["enabled"] and not c["token"]:', "if False:"),
 ("k-at", K, ' and not c["chat_id"].startswith("@")', ""),
]
NEAR = """test_v110 test_v1105 test_v111 test_v112 test_v113 test_v114 test_v1161 test_v1192 test_v120 test_v120b test_v120c test_v121e test_v121f test_v121g test_v121h test_v122 test_v1231 test_v124 test_v124_cfdns
test_v125_fix test_v127 test_v127_ch7b test_v127_s32b test_v127_s32j test_v127_tgout test_v18 test_v19 test_api""".split()


def tests(mods, d):
    p = subprocess.run([sys.executable, "-m", "unittest", "-f", *(["tests." + m for m in mods] if mods else [])] if mods else [sys.executable, "-m", "unittest", "discover", "tests"], cwd=d, capture_output=True, text=True, timeout=3000)
    bad = re.findall(r"^(?:FAIL|ERROR): (\S+) \(([^)]*)\)", p.stderr, re.M)
    bad = [x for x in bad if x[0] != "test_no_panel_no_names"]      # краснеет сам: считает посторонний пакет машины GitHub (зацепка 1б)
    if not mods and not bad and p.returncode and "FAILED" in p.stderr: return None
    return bad[0] if bad else (None if p.returncode == 0 else ("?", p.stderr[-200:]))


def rest(d, skip=()):
    """Остальные файлы тестов, каждый своим процессом, по шесть разом, до первого красного. → (файл, тест) или None; без skip — все красные."""
    import concurrent.futures as cf, glob
    mods = sorted("tests." + os.path.basename(p)[:-3] for p in glob.glob(d + "/tests/test_*.py")); near = {"tests." + m for m in NEAR}
    def one(m):
        try: p = subprocess.run([sys.executable, "-m", "unittest", "-f", m], cwd=d, capture_output=True, text=True, timeout=900)
        except subprocess.TimeoutExpired: return m, "время вышло"
        b = re.findall(r"^(?:FAIL|ERROR): (\S+)", p.stderr, re.M); return m, (b[0] if b else "?") if p.returncode else None
    red = []
    with cf.ThreadPoolExecutor(6) as ex:
        for f in cf.as_completed([ex.submit(one, m) for m in mods if m not in near and m not in skip]):
            if f.result()[1]:
                red.append(f.result())
                if skip is not None and skip != (): ex.shutdown(wait=True, cancel_futures=True); return red[0]
    return red if skip == () else None


if __name__ == "__main__":
    for i, f, a, b in M:
        n = open(f, encoding="utf-8").read().count(a)
        if n != 1: print("ЗАМЕНА", i, "найдена", n, "раз"); 
    assert len({m[0] for m in M}) == len(M)
    if sys.argv[1] == "check": print(len(M), "поломок"); sys.exit()
    k, n = map(int, sys.argv[1].split("/"))
    only = set(sys.argv[2].split(",")) if sys.argv[2:] else None        # только эти — сразу всеми тестами
    if only: M[:] = [m for m in M if m[0] in only]
    d = "/tmp/mut"; shutil.rmtree(d, ignore_errors=True); shutil.copytree(".", d, ignore=shutil.ignore_patterns(".git", "audit"))
    if only: bad = rest(d); print("контроль без поломки, красные сами:", bad, flush=True); bad = tuple(m for m, _ in bad) or ("-",)
    elif k == 0: print("контроль без поломки:", tests(NEAR, d), flush=True)
    for i, f, a, b in M[k::n]:
        s = open(f, encoding="utf-8").read(); p = f"{d}/{f}"
        if s.count(a) != 1: continue
        open(p, "w", encoding="utf-8").write(s.replace(a, b)); t = time.time(); r, w = (None if only else tests(NEAR, d)), "ближние"
        if r is None: r, w = (rest(d, bad) if only else tests(None, d)), "остальные файлы"
        open(p, "w", encoding="utf-8").write(s)
        print(f"MUT\t{i}\t{f}\t{'красный' if r else 'ВЫЖИЛА'}\t{r[0] + ' (' + r[1] + ')' if r else ''}\t{w}\t{time.time() - t:.0f} с", flush=True)

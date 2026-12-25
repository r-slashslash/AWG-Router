# ВРЕМЕННЫЙ стенд проверки Ю, часть 3: бот на настоящей панели. Telegram — свой: сервер HTTPS на этой машине под именем api.telegram.org (запись в
# hosts и свой сертификат — внутри контейнера панели). Подключается в конце dv.py (exec) и видит всё его. Удалить с веткой audit-tmp-yu-bot.
import http.server
import queue
import random
import ssl

CHAT, TOKEN = 424242, "123456789:" + "A" * 35


class TG:
    """Настоящий бот панели с этой стороны: getUpdates держит запрос, остальное запоминается."""

    def __init__(self):
        self.q, self.n, self.uid, self.msgs, self.log, self.toasts, self.files = queue.Queue(), 500, 1000, {}, [], {}, []
        self.lock = threading.Lock()

    def answer(self, method, p, files):
        if method == "getMe":
            return {"id": 1, "username": "yu_test_bot"}
        if method == "getUpdates":
            try:
                got = [self.q.get(timeout=min(float(p.get("timeout") or 0), 20))]
            except queue.Empty:
                return []
            while not self.q.empty():
                got.append(self.q.get_nowait())
            return got
        with self.lock:
            self.log.append((time.time(), method, p))
            if method == "answerCallbackQuery":
                self.toasts[p["callback_query_id"]] = p.get("text") or ""
                return True
            chat = int(p.get("chat_id") or 0)
            if method.startswith("send"):
                self.n += 1
                self.msgs[self.n] = {"chat": chat, "text": p.get("text") or p.get("caption") or "", "kb": self.kb(p)}
                if method == "sendDocument":
                    self.files.append((time.time(), chat, files.get("document", b"").decode(errors="replace")))
                return {"message_id": self.n, "chat": {"id": chat}, **({"photo": [{"file_id": f"f{self.n}"}]} if method == "sendPhoto" else {})}
            if method.startswith("editMessage"):
                mid = int(p["message_id"])
                cap = json.loads(p["media"]).get("caption") if isinstance(p.get("media"), str) else (p.get("media") or {}).get("caption")
                self.msgs[mid] = {"chat": chat, "text": p.get("text") or p.get("caption") or cap or "", "kb": self.kb(p)}
                return {"message_id": mid, "photo": [{"file_id": f"f{mid}"}]}
            return True

    @staticmethod
    def kb(p):
        m = p.get("reply_markup")
        m = json.loads(m) if isinstance(m, str) else m or {}
        return [b.get("callback_data") for r in m.get("inline_keyboard") or [] for b in r]

    def push(self, u):
        self.uid += 1
        self.q.put({"update_id": self.uid, **u})

    def last(self, chat=CHAT):
        with self.lock:
            return max((m for m, x in self.msgs.items() if x["chat"] == chat), default=1)

    def press(self, data, chat=CHAT, mid=None, secs=40):
        """Нажать кнопку → подсказка (ответ бота на нажатие — после дела)."""
        qid = f"q{self.uid + 1}"
        self.push({"callback_query": {"id": qid, "data": data, "from": {"id": chat, "language_code": "ru"}, "message": {"message_id": mid or self.last(chat), "chat": {"id": chat, "type": "private"}}}})
        end = time.time() + secs
        while qid not in self.toasts and time.time() < end:
            time.sleep(0.02)
        return self.toasts.get(qid)

    def say(self, text, chat=CHAT, wait=6.0):
        n = len(self.log)
        self.push({"message": {"message_id": 1, "date": int(time.time()), "text": text, "from": {"id": chat, "language_code": "ru"}, "chat": {"id": chat, "type": "private"}}})
        end = time.time() + wait
        while len(self.log) == n and time.time() < end:
            time.sleep(0.02)
        time.sleep(0.5)

    def screen(self, chat=CHAT):
        return self.msgs.get(self.last(chat)) or {"text": "", "kb": []}

    def doc(self, t0, chat=CHAT, secs=30):
        end = time.time() + secs
        while time.time() < end:
            for t, c, text in self.files:
                if t >= t0 and c == chat:
                    return text
            time.sleep(0.05)
        return None


tg = TG()


class TGH(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        ct, files = self.headers.get("Content-Type") or "", {}
        if "multipart" in ct:
            p = {}
            for part in raw.split(b"--" + ct.split("boundary=", 1)[1].encode()):
                head, _, body = part.partition(b"\r\n\r\n")
                m = re.search(rb'name="([^"]+)"', head)
                if m and b"filename=" in head:
                    files[m[1].decode()] = body[:-2]
                elif m:
                    p[m[1].decode()] = body[:-2].decode()
        else:
            p = json.loads(raw or b"{}")
        try:
            r = {"ok": True, "result": tg.answer(self.path.rsplit("/", 1)[-1], p, files)}
        except Exception as e:  # noqa: BLE001
            print("  fake telegram:", type(e).__name__, str(e)[:200], self.path[-30:], flush=True)
            r = {"ok": False, "error_code": 400, "description": "Bad Request: stand"}
        b = json.dumps(r).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def tg_up():
    if getattr(T, "tg", None):
        return
    d = f"{W}/tg"
    os.makedirs(d, exist_ok=True)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/k.pem", "-out", f"{d}/c.pem", "-days", "3", "-subj", "/CN=api.telegram.org", "-addext", "subjectAltName=DNS:api.telegram.org")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 443), TGH)
    cx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cx.load_cert_chain(f"{d}/c.pem", f"{d}/k.pem")
    srv.socket = cx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    T.tg = srv
    tg_know()
    api("PUT", "telegram", {"enabled": True, "token": TOKEN, "chat_id": str(CHAT), "control": True, "clients": True, "lang": "ru", "fallback": False, "via": "direct"})
    tg.say("/clients", wait=40)
    res("Клиенты" in tg.screen()["text"], "the panel's bot answers from the real panel", tg.screen()["text"][:80])


def tg_know():
    """Имя и сертификат своего Telegram — в контейнер панели (после его пересоздания — снова)."""
    pem = open(f"{W}/tg/c.pem").read()
    code = ("import ssl,sys;p=ssl.get_default_verify_paths();f=p.cafile or p.openssl_cafile;t=sys.stdin.read();o=open(f).read();open(f,'a').write('' if t in o else '\\n'+t);"
            "h=open('/etc/hosts').read();open('/etc/hosts','a').write('' if 'api.telegram' in h else '\\n127.0.0.1 api.telegram.org\\n')")
    sh("docker", "exec", "-i", "awg-router", "python3", "-c", code, input=pem)


def uid(e):
    return e.uid


def bot():
    """Бот владельца: выход одного клиента, «По умолчанию», «Вернуть балансировку», выключить и включить, новый клиент, удаление — на живых соединениях."""
    prep_new()
    tg_up()
    iv, bo = T.ivan, T.boris
    tg.press("c:" + iv)
    s = tg.screen()
    res(all(x in s["text"] for x in ("Phone", "Router", "Browser")), "the card names all three devices", s["text"].replace("\n", " | ")[:260])
    t0 = time.time()
    change("bot: Ivan's exit E1 → E2 (three devices, long connections too)", T.iv, lambda: note("toast: " + str(tg.press(f"cs:up:{uid(T.e2)}:{iv}"))), E1, E2)
    change("bot: E2 → Direct", T.iv, lambda: tg.press(f"cs:direct:{iv}"), E2, D)
    change("bot: Direct → E1", T.iv, lambda: tg.press(f"cs:up:{uid(T.e1)}:{iv}"), D, E1)
    change("bot: «Turn off» Ivan", T.iv, lambda: tg.press(f"off:{iv}"), E1, OFF)
    change("bot: «Turn on» Ivan", T.iv, lambda: tg.press(f"on:{iv}"), OFF, E1, secs=90)
    change("bot: Ivan as everyone (Direct)", T.iv, lambda: tg.press(f"cs:inherit:{iv}"), E1, D)
    both = T.iv + T.pe
    change("bot: E2 is Default for all — Ivan and Petya move", both, lambda: note("toast: " + str(tg.press(f"mg:all:{uid(T.e2)}"))), D, E2)
    change("bot: Direct is Default for all", both, lambda: tg.press("mg:all:direct"), E2, D)
    api("PUT", "routing", {"default": "block", "balance": {"on": True, "skip": [uid(T.e2)]}, "rules": []})
    ok = settle(both, E1, 60)
    res(ok is not None, "balancing in the panel (one exit, reserve Block): everybody on E1", f"{ok}s")
    change("bot: Direct is Default — balancing goes off", both, lambda: tg.press("mg:all:direct"), E1, D)
    change("bot: «Balancing back» for WireGuard only", [T.iv[1]], lambda: note("toast: " + str(tg.press("bb:wg"))), D, E1)
    quiet("…AmneziaWG and SOCKS5 stay Direct", [T.iv[0], T.iv[2]], D, time.time() - 4)
    for p in ("awg", "socks"):
        tg.press("bb:" + p)
    ok = settle(both, E1, 60)
    res(ok is not None, "bot: «Balancing back» for the other two", f"{ok}s")
    quiet("the blocked client all that time", T.bo, NONE, t0)
    tg.press("mg:all:direct")
    api("PUT", f"clients/{q(iv)}", {"outbound": T.up1})
    settle(T.iv, E1, 60)
    # старые кнопки: ключ стал устройством другого
    k = api("POST", "users", {"name": "Guest", "proto": "wg"})["public_key"]
    api("POST", f"devices/{q(bo)}", {"from": k})
    said = [tg.press(f"{x}:{k}") for x in ("off", "dlgo", "cs:direct")]
    r = next((c for c in state()["clients"] if c["public_key"] == k), {})
    res(bool(r.get("enabled")) and r.get("client") == bo, "old buttons about a key that is Boris's device now change nothing", f"{said}")
    quiet("…and Boris is blocked", T.bo, NONE, t0)
    api("DELETE", f"users/{q(k)}")
    # новый клиент из бота
    for p in ("wg", "awg"):
        t1 = time.time()
        tg.say(f"/add Bot {p}")
        tg.press("np:" + p)
        conf = tg.doc(t1)
        d = Dev(f"bot{p}{int(time.time()) % 1000}", p)
        d.configure(conf)
        d.run(dns_of(conf))
        ok = settle([d], D, 40)
        key = next(c["public_key"] for c in state()["clients"] if c["name"] == f"Bot {p}")
        res(ok is not None, f"bot: /add, {p}: the file from the chat works", f"{ok}s after start")
        tg.press("dl:" + key)
        change(f"bot: «Yes, delete» ({p})", [d], lambda key=key: tg.press("dlgo:" + key), D, OFF)
        d.down()


def chat():
    """Чат клиента: конфиг выбранного устройства — его, чужого — нет; устройство ушло к другому — его конфига больше нет."""
    prep_new()
    tg_up()
    st = state()
    url = lambda cid: next(c["share_url"] for c in st["clients"] if (c.get("client") or c["public_key"]) == cid) or ""
    tok = (st["groups"].get(T.ivan) or {}).get("share_url") or url(T.ivan) or ""
    if not tok:
        tok = api("POST", f"shares/{q(T.ivan)}", {})["url"]
    tok = tok.rsplit("/", 1)[-1]
    tg.say("/start " + tok, chat=5001)
    got = []
    for d, mine in ((T.iv[1], True), (T.iv[0], True), (T.bo[1], False)):
        time.sleep(1.3)
        tg.press("me:c", chat=5001)
        time.sleep(1.3)
        t0 = time.time()
        tg.press("me:d:" + d.key, chat=5001)
        doc = tg.doc(t0, chat=5001, secs=8 if mine else 5)
        want = api("GET", f"users/{q(d.key)}/config")["conf"]
        got.append((d.tag, doc == want if mine else doc is None))
    res(all(x for _, x in got), "the client's chat: his devices' configs, never another's", got)
    n0 = len(tg.log)
    for x in ("cl:0", "c:" + T.boris, "off:" + T.boris, "dlgo:" + T.boris, "bk"):
        tg.press(x, chat=5001, secs=3)
    tg.say("/clients", chat=5001)
    sent = [m for _, m, p in tg.log[n0:] if int(p.get("chat_id") or 0) == 5001 and "Boris" in json.dumps(p, ensure_ascii=False)]
    res(not sent and any(c.get("client") == T.boris and c["enabled"] for c in state()["clients"]), "the panel's buttons from a client's chat do nothing", len(sent))


def login():
    """Логин и пароль прокси сменили под открытыми соединениями: прежние обрываются, соседи не замечают, новые — работают."""
    prep_new()
    d = T.iv[2]
    other = api("POST", "users", {"name": "Proxy2", "proto": "socks"})["public_key"]
    o = Dev("proxy2", "socks").start(other)
    settle([o], D, 40)
    t0 = time.time()
    change("a new login and password of the proxy: the old connections drop, nothing by the old ones", [d], lambda: api("PUT", f"socks-login/{q(d.key)}", {"login": "ivan-new", "password": "Pa$$#w;0rd%/@:"}), E1, OFF, secs=30)
    quiet("the neighbour's proxy didn't notice", [o], D, t0, f"arrivals a second {round(len(seen.of({o.tag}, t0)) / max(1, time.time() - t0), 1)}")
    d.halt()
    d.start()
    ok = settle([d], E1, 40)
    res(ok is not None, "…and the new ones work (signs # ; % / @ : in the password)", f"{ok}s")
    c = api("GET", f"users/{q(d.key)}/config")
    r = nx(o.ns, "curl", "-sS", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", "--proxy", re.sub(r"@.*", f"@{o.host}:{c['port']}", c["url"]).replace("socks5://", "socks5h://"), f"http://{SITE}/x", check=False)
    res(r.stdout.strip() == "200", "curl takes the line «as one line» as it is", (r.stdout + r.stderr)[:120])
    try:
        api("PUT", f"socks-login/{q(other)}", {"login": "ivan-new", "password": "another-pass"})
        res(False, "a taken login is refused")
    except RuntimeError as e:
        res("socks_login_taken" in str(e), "a taken login is refused, both stay as they were", mask(str(e))[:120])
    api("DELETE", f"users/{q(other)}")
    o.down()


def crowd():
    """Бот и две вкладки разом: выключают, включают, меняют срок и выход одного клиента, добавляют и отделяют устройства другого — «Блокировать» держится."""
    prep_new()
    tg_up()
    t0, stop, err, did, lock = time.time(), time.time() + (40 if SMALL else 70), [], collections.Counter(), threading.Lock()

    def by_bot():
        R = random.Random(5)
        while time.time() < stop:
            x = R.choice([f"off:{T.boris}", f"on:{T.boris}", f"c:{T.boris}", "cl:0", f"off:{T.ivan}", f"on:{T.ivan}", "st", "ex", f"co:{T.ivan}", f"cs:up:{uid(T.e1)}:{T.ivan}"])
            r = tg.press(x)
            with lock:
                did["bot " + x.split(":")[0]] += 1
                if r is None or "⚠️" in r:
                    err.append(f"{x.split(':')[0]}: {r}")

    def by_panel(seed):
        R, a = random.Random(seed), Api()
        while time.time() < stop:
            what = R.choice(["add", "name", "on"])
            try:
                if what == "add":
                    k = a("POST", f"devices/{q(T.boris)}", {"name": f"C{R.randint(1, 999)}", "proto": R.choice(["awg", "wg", "socks"])})["public_key"]
                    a("DELETE", f"users/{q(k)}")
                elif what == "name":
                    a("PUT", f"users/{q(T.boris)}", {"name": f"Boris{R.randint(1, 9)}"})
                else:
                    a("PUT", f"users/{q(T.boris)}", {"enabled": True})
                did["panel " + what] += 1
            except RuntimeError as e:
                with lock:
                    err.append(f"{what}: {mask(str(e))[:110]}")
    ths = [threading.Thread(target=by_bot), *(threading.Thread(target=by_panel, args=(s,)) for s in (1, 2))]
    [t.start() for t in ths], [t.join() for t in ths]
    for c in (T.boris, T.ivan):
        api("PUT", f"users/{q(c)}", {"enabled": True})
    api("PUT", f"users/{q(T.boris)}", {"name": "Boris"})
    quiet("the bot and two tabs at once: the blocked client goes nowhere, Ivan — only by his exit", T.bo, NONE, t0, f"{dict(did)}")
    quiet("…Ivan", T.iv, E1, t0)
    res(not err, "…no errors", err[:5])
    settle(T.iv, E1, 60)


def balone():
    """Ю3.01: включён один WireGuard, балансировка — «По умолчанию»; бот: «Напрямую», потом «Вернуть балансировку». Только сразу после basic: своей
    записи «По умолчанию» у WireGuard быть не должно (после bot она есть, и находки не видно — первый прогон)."""
    prep_new()
    tg_up()
    way = lambda: json.dumps({"awg": {k: state()["routing"].get(k) for k in ("default", "balance")}, "own": state()["routing"].get("protos")}, ensure_ascii=False)
    api("PUT", f"clients/{q(T.ivan)}", {"outbound": "inherit"})
    api("PUT", "routing", {"default": "block", "balance": {"on": True, "skip": [uid(T.e2)]}, "rules": []})
    settle(T.iv, E1, 60)
    api("PUT", "server", {"awg_on": False, "confirm": True})
    api("PUT", "server", {"socks": {"on": False}, "confirm": True})
    time.sleep(8)
    r = [T.iv[1]]
    note(f"WireGuard alone, balancing: settled E1 {settle(r, E1, 60)}s; protocols on {state()['protos_on']}; {way()}")
    tg.press("mg:wg:direct")
    note(f"«Direct» is Default: settled Direct {settle(r, D, 60)}s; {way()}")
    t = tg.press("bb:wg")
    time.sleep(10)
    t0 = time.time()
    time.sleep(6)
    ev = seen.of({r[0].tag}, t0)
    res(bool(ev) and not [e for e in ev if e[3] != "E1"], "Ю3.01: WireGuard alone, «Balancing back» — its client goes by the balancing", f"the toast «{t}»; 10–16 s later: {tally(ev)[:300]}; {way()}")
    t = tg.press("bb:wg")
    note(f"the second press «{t}»: settled E1 {settle(r, E1, 40)}s; {way()}")
    api("PUT", "server", {"awg_on": True, "confirm": True})
    api("PUT", "server", {"socks": {"on": True}, "confirm": True})
    wait_on()

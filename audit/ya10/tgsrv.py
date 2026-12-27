"""Свой Telegram для части 10: Bot API по HTTP с правилами настоящего — очередь getUpdates (первые 100, подтверждение, отрицательный offset),
webhook и 409, длина текста 4096 и подписи 1024 в единицах UTF-16, разметка HTML, кнопка 1–64 байта, адрес кнопки, «not modified», размеры фото.
Правила — по документации Bot API (core.telegram.org/bots/api); чего в ней нет числом, помечено note."""
import html, html.parser, http.server, json, re, struct, threading, time, socket
NOW = time.time          # часы Telegram: подмена time.time в тесте их не сдвигает
TAGS = {"b", "strong", "i", "em", "u", "ins", "s", "strike", "del", "code", "pre", "a", "tg-spoiler", "blockquote", "span", "tg-emoji"}
u16 = lambda s: len(s.encode("utf-16-le")) // 2
class Bad(Exception):
    def __init__(self, d, code=400, **par): super().__init__(d); self.d, self.code, self.par = d, code, par
class P(html.parser.HTMLParser):
    def __init__(self): super().__init__(convert_charrefs=True); self.st, self.out = [], ""
    def handle_starttag(self, t, a):
        if t not in TAGS: raise Bad(f"Bad Request: can't parse entities: Unsupported start tag \"{t}\"")
        self.st.append(t)
    def handle_endtag(self, t):
        if not self.st or self.st[-1] != t: raise Bad(f"Bad Request: can't parse entities: Unexpected end tag {t}")
        self.st.pop()
    def handle_data(self, d): self.out += d
def plain(s, mode):
    if mode != "HTML": return s
    if re.search(r"<(?![a-zA-Z/])", s) or re.search(r"&(?!(lt|gt|amp|quot|#\d+|#x[0-9a-fA-F]+);)", s) and False: raise Bad("Bad Request: can't parse entities")
    p = P(); p.feed(s); p.close()
    if p.st: raise Bad("Bad Request: can't parse entities: Can't find end tag corresponding to start tag " + p.st[-1])
    return p.out
class Tg:
    def __init__(self, port=0, sock=None, ctx=None):
        self.lock = threading.RLock(); self.cv = threading.Condition(self.lock)
        self.bots, self.calls, self.fail, self.notes = {}, [], None, []
        self.delay = 0
        me = self
        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): pass
            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                me.peers.append((time.time(), self.client_address[0]))
                m = re.match(r"/bot([^/]+)/(\w+)$", self.path); tok, meth = m[1], m[2]
                p, files = me.form(raw, self.headers.get("Content-Type") or "")
                f = me.fail(meth, p, tok) if me.fail else None
                if f == "drop": self.connection.shutdown(socket.SHUT_RDWR); self.close_connection = True; return
                if f == "html": return self.out(502, b"<html>502 Bad Gateway</html>", "text/html")
                if f == "half":
                    self.send_response(200); self.send_header("Content-Length", "500"); self.end_headers(); self.wfile.write(b'{"ok":true,'); self.close_connection = True; return
                if isinstance(f, (int, float)) and not isinstance(f, bool): time.sleep(f); f = None
                if me.delay: time.sleep(me.delay)
                t = NOW()
                try:
                    if isinstance(f, tuple): raise Bad(f[1], f[0], **(f[2] if len(f) > 2 else {}))
                    r = {"ok": True, "result": me.do(tok, meth, p, files)}; code = 200
                except Bad as e:
                    r = {"ok": False, "error_code": e.code, "description": e.d, **({"parameters": e.par} if e.par else {})}; code = e.code
                with me.lock:
                    me.calls.append((t, tok, meth, p, r))
                self.out(code, json.dumps(r).encode())
            def out(self, code, b, ct="application/json"):
                self.send_response(code); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(b))); self.end_headers()
                try: self.wfile.write(b)
                except OSError: pass
        if sock is None: self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
        else:               # готовый сокет (в другой сети) с TLS
            self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H, bind_and_activate=False); self.srv.socket.close(); self.srv.socket = ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False); self.srv.server_address = sock.getsockname()
        self.srv.daemon_threads = True; self.peers = []
        self.port = self.srv.server_address[1]; threading.Thread(target=self.srv.serve_forever, daemon=True).start()
    @staticmethod
    def form(raw, ct):
        if "multipart" not in ct: return json.loads(raw or b"{}"), {}
        p, files = {}, {}
        for part in raw.split(b"--" + ct.split("boundary=", 1)[1].encode()):
            head, _, body = part.partition(b"\r\n\r\n"); m = re.search(rb'name="([^"]+)"', head)
            if m and b"filename=" in head: files[m[1].decode()] = (re.search(rb'filename="([^"]*)"', head)[1].decode(), body[:-2])
            elif m: p[m[1].decode()] = body[:-2].decode()
        for k in ("reply_markup", "media"):
            if isinstance(p.get(k), str): p[k] = json.loads(p[k])
        return p, files
    def bot(self, tok):
        return self.bots.setdefault(tok, {"q": [], "n": 1000, "webhook": "", "msgs": {}, "mid": 100, "polls": 0, "allowed": None, "name": "ya10_test_bot", "toasts": {}, "cmds": {}, "revoked": False})
    def push(self, tok, u):
        with self.cv:
            b = self.bot(tok); kind = next(iter(u))
            if b["allowed"] is not None and kind not in b["allowed"]: return
            b["n"] += 1; b["q"].append({"update_id": b["n"], **u}); self.cv.notify_all(); return b["n"]
    def do(self, tok, meth, p, files):
        b = self.bot(tok)
        if b["revoked"]: raise Bad("Unauthorized", 401)
        if meth == "getMe": return {"id": 1, "is_bot": True, "username": b["name"]}
        if meth == "deleteWebhook": b["webhook"] = ""; return True
        if meth == "getUpdates": return self.updates(b, p)
        if meth in ("setMyCommands", "deleteMyCommands"):
            sc = p.get("scope") or {}
            if str(sc.get("chat_id", "")).startswith("-100") and b.get("channel") == str(sc.get("chat_id")): raise Bad("Bad Request: can't change commands in channel chats")
            for c in p.get("commands") or []:
                if not re.fullmatch(r"[a-z0-9_]{1,32}", c["command"]) or not 1 <= len(c["description"]) <= 256: raise Bad("Bad Request: BOT_COMMAND_INVALID")
            b["cmds"][str(sc.get("chat_id", "default"))] = p.get("commands"); return True
        with self.lock:
            if meth == "answerCallbackQuery":
                t = p.get("text") or ""
                if u16(t) > 200: raise Bad("Bad Request: MESSAGE_TOO_LONG")
                b["toasts"][p["callback_query_id"]] = t; return True
            chat = str(p.get("chat_id") or "")
            if chat in b.get("blocked", ()): raise Bad("Forbidden: bot was blocked by the user", 403)
            if meth == "deleteMessage":
                if (chat, int(p["message_id"])) not in b["msgs"]: raise Bad("Bad Request: message to delete not found")
                del b["msgs"][(chat, int(p["message_id"]))]; return True
            self.markup(p.get("reply_markup"))
            if meth == "sendMessage":
                t = plain(p.get("text") or "", p.get("parse_mode"))
                if not t.strip(): raise Bad("Bad Request: message text is empty")
                if u16(t) > 4096: raise Bad("Bad Request: message is too long")
                return self.new(b, chat, text=t, raw=p.get("text"), kb=p.get("reply_markup"), photo=False)
            if meth in ("sendPhoto", "sendDocument"):
                c = plain(p.get("caption") or "", p.get("parse_mode"))
                if u16(c) > 1024: raise Bad("Bad Request: message caption is too long")
                f = files.get("photo" if meth == "sendPhoto" else "document")
                if meth == "sendPhoto" and f: self.dims(f[1])
                if not f and not str(p.get("photo", "")).startswith("fid"): raise Bad("Bad Request: wrong file identifier/HTTP URL specified")
                return self.new(b, chat, text=c, raw=p.get("caption"), kb=p.get("reply_markup"), photo=meth == "sendPhoto", file=f)
            if meth.startswith("editMessage"):
                k = (chat, int(p["message_id"])); m = b["msgs"].get(k)
                if not m: raise Bad("Bad Request: message to edit not found")
                if meth == "editMessageText":
                    if m["photo"]: raise Bad("Bad Request: there is no text in the message to edit")
                    t = plain(p.get("text") or "", p.get("parse_mode"))
                    if not t.strip(): raise Bad("Bad Request: message text is empty")
                    if u16(t) > 4096: raise Bad("Bad Request: message is too long")
                    raw = p.get("text")
                elif meth == "editMessageCaption":
                    if not m["photo"]: raise Bad("Bad Request: there is no caption in the message to edit")
                    raw = p.get("caption") or ""; t = plain(raw, p.get("parse_mode"))
                    if u16(t) > 1024: raise Bad("Bad Request: message caption is too long")
                else:
                    md = p["media"]; raw = md.get("caption") or ""; t = plain(raw, md.get("parse_mode"))
                    if u16(t) > 1024: raise Bad("Bad Request: message caption is too long")
                    if md["media"].startswith("attach://"): self.dims(files[md["media"][9:]][1]); m["file"] = files[md["media"][9:]]
                    elif not md["media"].startswith("fid"): raise Bad("Bad Request: wrong file identifier/HTTP URL specified")
                    m["photo"] = True
                if meth != "editMessageMedia" and (raw or "") == (m["raw"] or "") and json.dumps(p.get("reply_markup")) == json.dumps(m["kb"]): raise Bad("Bad Request: message is not modified: specified new message content and reply markup are exactly the same as a current content and reply markup of the message")
                m.update(text=t, raw=raw, kb=p.get("reply_markup"), edit=NOW()); return self.view(k, m)
        raise Bad("Not Found", 404)
    def dims(self, png):
        if png[:4] != b"\x89PNG": raise Bad("Bad Request: IMAGE_PROCESS_FAILED")
        w, h = struct.unpack(">II", png[16:24])
        if w + h > 10000 or max(w, h) / min(w, h) > 20 or len(png) > 10 * 2**20: raise Bad("Bad Request: PHOTO_INVALID_DIMENSIONS")
    def markup(self, m):
        rows = (m or {}).get("inline_keyboard")
        if rows is None: return
        n = 0
        for r in rows:
            for x in r:
                n += 1
                if not (x.get("text") or "").strip(): raise Bad("Bad Request: inline keyboard button text is empty")
                if "callback_data" in x and not 1 <= len(x["callback_data"].encode()) <= 64: raise Bad("Bad Request: BUTTON_DATA_INVALID")
                if "url" in x and not re.match(r"(https?://([a-z0-9-]+\.)+[a-z0-9-]+|https?://\[|tg://)", x["url"]): raise Bad(f"Bad Request: inline keyboard button URL '{x['url']}' is invalid: Wrong HTTP URL")
        size = len(json.dumps(m, ensure_ascii=False).encode())
        if n > 100 or size > 10000: self.notes.append((n, size))
    def new(self, b, chat, **kw):
        b["mid"] += 1; b["msgs"][(chat, b["mid"])] = {**kw, "edit": None, "t": NOW()}; return self.view((chat, b["mid"]), b["msgs"][(chat, b["mid"])])
    def view(self, k, m):
        return {"message_id": k[1], "date": int(m["t"]), "chat": {"id": int(k[0]) if k[0].lstrip("-").isdigit() else 0}, **({"photo": [{"file_id": "fid-s"}, {"file_id": f"fid{k[1]}"}]} if m["photo"] else {"text": m["text"]})}
    def updates(self, b, p):
        with self.cv:
            if b["webhook"]: raise Bad("Conflict: can't use getUpdates method while webhook is active; use deleteWebhook to delete the webhook first", 409)
            if "allowed_updates" in p: b["allowed"] = p["allowed_updates"]
            off, lim, to = int(p.get("offset") or 0), int(p.get("limit") or 100), float(p.get("timeout") or 0)
            if off > 0: b["q"] = [u for u in b["q"] if u["update_id"] >= off]
            elif off < 0: b["q"] = b["q"][off:]
            b["polls"] += 1; mine = b["polls"]; end = NOW() + to
            while not b["q"] and NOW() < end:
                self.cv.wait(min(1, max(.01, end - NOW())))
                if b["polls"] != mine: raise Bad("Conflict: terminated by other getUpdates request; make sure that only one bot instance is running", 409)
            return b["q"][:lim]

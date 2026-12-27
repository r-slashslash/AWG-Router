"""Свои DNS и Cloudflare для стенда сертификата: python3 fakes.py <адрес сервера>. DNS — 127.0.0.1:53053 (для pebble) и 127.0.0.1:53 (для lego); Cloudflare — HTTPS 127.0.0.2:443.
Зона ya10.test: panel.ya10.test и web.ya10.test → адрес сервера; TXT ставит «Cloudflare»."""
import http.server, json, os, re, socketserver, ssl, struct, sys, threading
IP, W = sys.argv[1], "/root/ya10"
TXT, REC, BADTOKEN = {}, {}, "bad" * 14
LOG = open(f"{W}/cf.log", "a", buffering=1)


def name(b, i):
    out = []
    while b[i]:
        out.append(b[i + 1:i + 1 + b[i]].decode("latin-1")); i += b[i] + 1
    return ".".join(out).lower(), i + 1


def enc(n):
    return b"".join(bytes([len(x)]) + x.encode() for x in n.strip(".").split(".") if x) + b"\0"


def rr(n, t, data, ttl=1):
    return enc(n) + struct.pack(">HHIH", t, 1, ttl, len(data)) + data


SOA = enc("ns.ya10.test") + enc("root.ya10.test") + struct.pack(">IIIII", 1, 60, 60, 60, 1)


def answer(q):
    n, i = name(q, 12)
    t = struct.unpack(">H", q[i:i + 2])[0]
    an, au = [], []
    ours = n == "ya10.test" or n.endswith(".ya10.test")
    if n == "ya10.test" and t == 6: an = [rr(n, 6, SOA)]
    elif n == "ya10.test" and t == 2: an = [rr(n, 2, enc("ns.ya10.test"))]
    elif t == 1 and n in ("panel.ya10.test", "web.ya10.test"): an = [rr(n, 1, bytes(map(int, IP.split("."))))]
    elif t == 1 and n == "ns.ya10.test": an = [rr(n, 1, bytes([127, 0, 0, 1]))]
    elif t == 1 and n == "api.cloudflare.com": an = [rr(n, 1, bytes([127, 0, 0, 2]))]
    elif t == 16 and n in TXT: an = [rr(n, 16, bytes([len(v)]) + v.encode()) for v in TXT[n]]
    if ours and not an: au = [rr("ya10.test", 6, SOA)]
    LOG.write(f"dns {n} {t} {len(an)}\n")
    return q[:2] + struct.pack(">HHHHH", 0x8580 if ours or an else 0x8583, 1, len(an), len(au), 0) + q[12:i + 4] + b"".join(an + au)


class U(socketserver.BaseRequestHandler):
    def handle(self):
        d, s = self.request
        try: s.sendto(answer(d), self.client_address)
        except Exception as e: LOG.write(f"dns error {e}\n")


class Tc(socketserver.BaseRequestHandler):
    def handle(self):
        d = self.request.recv(2000); a = answer(d[2:]); self.request.sendall(struct.pack(">H", len(a)) + a)


class CF(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def go(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        tok = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
        LOG.write(f"cf {self.command} {self.path} {body.get('name', '')}\n")
        z = {"id": "z1", "name": "ya10.test", "status": "active"}
        if tok == BADTOKEN: return self.out(403, None, [{"code": 9109, "message": "Invalid access token"}])
        if self.path.startswith("/client/v4/zones?") or self.path == "/client/v4/zones":
            m = re.search(r"name=([^&]+)", self.path); return self.out(200, [z] if not m or m[1] == "ya10.test" else [])
        if "/dns_records" in self.path:
            if self.command == "POST":
                i = f"r{len(REC) + 1}"; n = body["name"].lower().strip("."); v = body["content"].strip('"')
                REC[i] = (n, v); TXT.setdefault(n, []).append(v); return self.out(200, {"id": i, **body})
            if self.command == "DELETE":
                n, v = REC.pop(self.path.rsplit("/", 1)[1]); TXT[n].remove(v); return self.out(200, {"id": "x"})
            return self.out(200, [{"id": i, "type": "TXT", "name": n, "content": v} for i, (n, v) in REC.items()])
        self.out(404, None, [{"code": 1, "message": "no such"}])
    def out(self, code, result, errors=()):
        n = len(result) if isinstance(result, list) else 1
        b = json.dumps({"success": code == 200, "errors": list(errors), "messages": [], "result": result, "result_info": {"page": 1, "per_page": 50, "count": n, "total_count": n, "total_pages": 1}}).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = go


socketserver.TCPServer.allow_reuse_address = True
for a in (("127.0.0.1", 53053), ("127.0.0.1", 53)):
    threading.Thread(target=socketserver.ThreadingUDPServer(a, U).serve_forever, daemon=True).start()
    threading.Thread(target=socketserver.ThreadingTCPServer(a, Tc).serve_forever, daemon=True).start()
try: srv = http.server.ThreadingHTTPServer(("127.0.0.2", 443), CF)
except OSError as e:
    import subprocess
    print("443 занят:", e, subprocess.run(["ss", "-Hltnp", "sport = :443"], capture_output=True, text=True).stdout, flush=True); threading.Event().wait()
cx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); cx.load_cert_chain(f"{W}/cf.pem", f"{W}/cf.key"); srv.socket = cx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()

"""ВРЕМЕННО, исправления Я, чат 6в: github.com, который отдаёт выпуск не целиком. ghfake.py <сертификат> <ключ> <настоящий архив> <файл с видом>.
Вид: 504 — оба файла; sum — 504 только на .sha256; cut — половина архива и обрыв; stall — половина и тишина; ok."""
import hashlib, http.server, ssl, sys, time
CERT, KEY, TGZ, MODE = sys.argv[1:5]
DATA = open(TGZ, "rb").read()


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        m = open(MODE).read().strip()
        print(time.strftime("%T"), m, self.path, flush=True)
        su = self.path.endswith(".sha256")
        if m == "504" or m == "sum" and su:
            self.send_response(504)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if su:
            body = (hashlib.sha256(DATA).hexdigest() + "  awg-router.tar.gz\n").encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(DATA)))
        self.end_headers()
        if m in ("cut", "stall"):
            self.wfile.write(DATA[:len(DATA) // 2])
            self.wfile.flush()
            if m == "stall":
                time.sleep(600)
            self.close_connection = True
            return
        self.wfile.write(DATA)

    def log_message(self, *a):
        pass


s = http.server.ThreadingHTTPServer(("127.0.0.1", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain(CERT, KEY)
s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()

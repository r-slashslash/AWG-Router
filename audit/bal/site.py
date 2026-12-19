"""«Сайт» за выходом (198.51.100.80): /who — имя выхода; /dl?<Мбит/с> — поток без конца с этой скоростью."""
import http.server
import sys
import time

NAME = sys.argv[1]


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        if self.path == "/who":
            self.wfile.write(NAME.encode())
            return
        rate, t0, sent = float(self.path.split("?")[1]) * 125000, time.monotonic(), 0
        self.wfile.write(NAME.encode() + b"\n")
        while True:
            n = int((time.monotonic() - t0) * rate) - sent
            if n > 0:
                self.wfile.write(b"x" * min(n, 1 << 20))
                sent += min(n, 1 << 20)
            time.sleep(0.05)

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("198.51.100.80", 80), H).serve_forever()

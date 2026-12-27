"""Стенд части 10 проверки Я: общее — настоящая панель на машине GitHub, её API и помощники. Адреса и пароли не печатаются."""
import http.cookiejar, json, os, re, socket, ssl, subprocess, sys, time, urllib.error, urllib.request
DIR = "/opt/awg-router"
MODE = os.environ.get("MODE", "container")
RES = []


def sh(*a, check=True, timeout=300, **k):
    p = subprocess.run(a, capture_output=True, text=True, timeout=timeout, **k)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(a)[:120]}: rc={p.returncode} {(p.stderr or p.stdout)[-300:]}")
    return p


def env():
    out = {}
    for x in open(f"{DIR}/.env"):
        k, s, v = x.strip().partition("=")
        if s and not k.startswith("#"):
            out[k] = v
    return out


HIDE = []


def mask(s):
    s = str(s)
    for h in HIDE:
        s = s.replace(h, "***")
    return s


def res(ok, what, more=""):
    RES.append(bool(ok))
    print(("ok    " if ok else "FAIL  ") + mask(what) + (f" — {mask(more)}" if more != "" else ""), flush=True)


def note(s):
    print("      " + mask(s), flush=True)


def title(s):
    print(f"\n=== {s} [{MODE}] {time.strftime('%H:%M:%S')}", flush=True)


class Api:
    def __init__(self, host="127.0.0.1"):
        e = env()
        self.pw, self.port, self.base, self.host = e["PANEL_PASSWORD"], int(e["PANEL_PORT"]), e["PANEL_BASE_PATH"], host
        for h in (self.pw, self.base.strip("/"), e.get("PUBLIC_HOST", "")):
            if len(h) >= 4 and h not in HIDE:
                HIDE.append(h)
        self.jar = None

    def scheme(self):
        """https или http: по первому байту ответа."""
        cx = ssl._create_unverified_context()
        try:
            with socket.create_connection((self.host, self.port), 5) as s, cx.wrap_socket(s):
                return "https"
        except (ssl.SSLError, ConnectionResetError):
            return "http"

    def __call__(self, m, path, body=None, timeout=600):
        if self.jar is None:
            self.jar = http.cookiejar.CookieJar()
            self.sch = self.scheme()
            self.op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.jar), urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
            self("POST", "login", {"password": self.pw})
        r = urllib.request.Request(f"{self.sch}://{self.host}:{self.port}{self.base}/api/{path}", method=m, data=json.dumps(body).encode() if body is not None or m != "GET" else None, headers={"Content-Type": "application/json"})
        try:
            with self.op.open(r, timeout=timeout) as x:
                return json.loads(x.read())
        except urllib.error.HTTPError as e:
            t = e.read().decode(errors="replace")
            if e.code == 401 and path != "login":
                self.jar = None
                return self(m, path, body, timeout)
            raise RuntimeError(f"{m} {path}: {e.code} {t[:400]}") from None


def wait_port(port, secs=900, host="127.0.0.1"):
    t = time.time()
    while time.time() - t < secs:
        try:
            socket.create_connection((host, port), 2).close()
            return round(time.time() - t, 1)
        except OSError:
            time.sleep(0.5)
    return None


def set_env(**kw):
    p = f"{DIR}/.env"
    ls = [x for x in open(p).read().splitlines() if x.partition("=")[0] not in kw]
    open(p, "w").write("\n".join(ls + [f"{k}={v}" for k, v in kw.items()]) + "\n")


def up():
    sh("docker", "compose", "up", "-d", "--force-recreate", "awg-router", cwd=DIR)


def logs(since="10m", pat=""):
    p = sh("docker", "logs", "--since", since, "awg-router", check=False)
    return [mask(x)[:260] for x in (p.stdout + p.stderr).splitlines() if re.search(pat, x)]


def cert(port, host="127.0.0.1", name=None):
    """Сертификат, который отдаёт панель: (издатель, имена, сколько осталось с)."""
    cx = ssl._create_unverified_context()
    with socket.create_connection((host, port), 10) as s, cx.wrap_socket(s, server_hostname=name) as t:
        der = t.getpeercert(True)
    open("/tmp/p.der", "wb").write(der)
    x = sh("openssl", "x509", "-inform", "DER", "-in", "/tmp/p.der", "-noout", "-issuer", "-enddate", "-ext", "subjectAltName").stdout
    end = time.mktime(time.strptime(re.search(r"notAfter=(.*) GMT", x)[1], "%b %d %H:%M:%S %Y")) - time.timezone
    return re.search(r"issuer=(.*)", x)[1].strip(), re.findall(r"(?:DNS|IP Address):([^,\s]+)", x), round(end - time.time())


def finish():
    print(f"\n== {sum(RES)} ok, {len(RES) - sum(RES)} FAIL", flush=True)
    sys.exit(0)

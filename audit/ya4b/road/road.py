"""ВРЕМЕННЫЙ стенд проверки Я, часть 11б: README буквально — на двух настоящих серверах (boot.sh). «За границей» идёт по README.md (en), «здесь» —
по README.ru.md. Нажатия — по словам из текста README: слова нет в тексте или на экране — FAIL. Что увидел сайт, смотрит tcpdump на мосту:
кто из серверов открыл соединение.   road.py [фазы через запятую]"""
import json, os, pty, re, select, shlex, subprocess, sys, threading, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from playwright.sync_api import sync_playwright
SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
W, HERE, FAR = "/root/road", "198.51.100.5", "198.51.100.44"
KEY = ["-i", f"{W}/key", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=8"]
README = {"en": open(f"{SRC}/README.md", encoding="utf-8").read(), "ru": open(f"{SRC}/README.ru.md", encoding="utf-8").read()}
ENVX = "export AWGR_SRC_URL=http://198.51.100.1:8000/awg-router.tar.gz; "
fails, secrets = [], set()
os.makedirs(f"{W}/shots", exist_ok=True)

def hide(s):
    for x in sorted(secrets, key=len, reverse=True): s = s.replace(x, "****")
    s = re.sub(r"(?<![0-9a-f])[0-9a-f]{12}/", "****/", s); s = re.sub(r"(Password: +)(?!changed)\S+", r"\1****", s)
    s = re.sub(r"(PrivateKey|PresharedKey|PublicKey|HeaderProtectionKey)( ?= ?)\S+", r"\1\2…", s); s = re.sub(r"\b(user|pass|login|password)=[^&\"\s]+", r"\1=…", s)
    return re.sub(r"\b(?!127\.|10\.|1\.1\.|1\.0\.|8\.8\.|77\.88\.|198\.51\.|5\.45\.|172\.|192\.168\.|169\.254\.)\d{1,3}(?:\.\d{1,3}){3}\b", "<ip>", s)
def say(*a): print(f"[{time.strftime('%H:%M:%S')}]", hide(" ".join(str(x) for x in a)), flush=True)
def res(ok, what, detail=""):
    print(f"RESULT {'ok  ' if ok else 'FAIL'} {hide(what)} :: {hide(str(detail))[:900]}", flush=True)
    if not ok: fails.append(what)
def note(what, detail=""): print(f"NOTE {hide(what)} :: {hide(str(detail))[:1500]}", flush=True)
def ssh(ip, cmd, timeout=300, check=False):
    r = subprocess.run(["ssh", *KEY, f"root@{ip}", cmd], capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    if check and r.returncode: raise RuntimeError(f"{cmd[:80]}: rc={r.returncode} {(r.stderr or r.stdout)[-400:]}")
    return ANSI.sub("", r.stdout + (("\n" + r.stderr) if r.returncode else ""))
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
ASK = re.compile(r"(Enter a number \[\d+\]: |Panel port \[\d+\]: |Domain \(Enter[^\n]*\): |\[[Yy]/[Nn]\]:? ?|: ?)$")

def console(ip, cmd, answers=None, limit=1500):
    """Команда в настоящем терминале (ssh -tt). На каждый вопрос — Enter; answers: {кусок вопроса: ответ}. → (строки, код)"""
    pid, fd = pty.fork()
    if pid == 0: os.execvp("ssh", ["ssh", "-tt", *KEY, f"root@{ip}", cmd])
    t0, line, asked, out, since, quiet = time.time(), "", None, [], 0, time.time()
    while time.time() - t0 < limit:
        r, _, _ = select.select([fd], [], [], 1)
        if r:
            try: data = os.read(fd, 65536).decode("utf-8", "replace")
            except OSError: break
            if not data: break
            quiet = time.time(); line += data; *done, line = line.split("\n")
            if done: asked = None
            for x in done:
                x = ANSI.sub("", x.rstrip("\r").split("\r")[-1]); out.append(x); print(f"  {time.time() - t0:6.1f}|{hide(x)}", flush=True)
        tail = ANSI.sub("", line)
        if tail.strip() and time.time() - quiet > 0.6 and ASK.search(tail) and tail != asked:
            asked = tail; a, menu = "", "\n".join(out[since:]); since = len(out) + 1
            for k, v in (answers or {}).items():
                if k in menu or k in tail:
                    if v.startswith("#"):          # «#текст» — номер пункта, в котором есть этот текст
                        m = re.findall(r"(?m)^\s*(\d+)\) .*" + re.escape(v[1:]), menu); a = m[-1] if m else ""
                    else: a = v
            print(f"  {time.time() - t0:6.1f}|{hide(tail)}  ⏎ {a or '(Enter)'}", flush=True); out.append(tail.rstrip() + " ")
            os.write(fd, (a + "\n").encode())
    try: rc = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    except ChildProcessError: rc = -1
    if line.strip(): out.append(ANSI.sub("", line))
    return out, rc

# ------------------------------------------------------------------ панель: нажатия словами README
JS_FIND = r"""([w, kind]) => { const vis = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; };
  const d = [...document.querySelectorAll('dialog[open]')].pop(), root = d || document.body;
  const nz = (s) => s.replace(/[\u200c\u200e\u200f\u2066-\u2069]/g, '').replace(/^[^\p{L}\p{N}«»]+/u, '').replace(/\s+/g, ' ').trim().toLowerCase(); w = nz(w);
  const all = [...root.querySelectorAll(kind)].filter((e) => vis(e) && (d || !e.closest('dialog'))); const e = all.find((x) => nz(x.textContent || '') === w); if (!e) return null; e.scrollIntoView({ block: 'center' });
  const q = e.matches('label') ? e.querySelector('input') || e : e; const b = q.getBoundingClientRect(); return [b.x + b.width / 2, b.y + b.height / 2, !!q.checked]; }"""
class UI:
    def __init__(self, pg, lang, name): self.pg, self.lang, self.name, self.n, self.sect = pg, lang, name, 0, ""
    def step(self, start):       # откуда слова: абзац README, который начинается так
        L = [x for x in README[self.lang].split("\n") if x.startswith(start)]; assert L, start; self.sect = L[0]
    def word(self, w):
        assert w in self.sect or w in README[self.lang], f"в README ({self.lang}) нет слов «{w}»"; return w
    def shot(self, what): self.n += 1; self.pg.screenshot(path=f"{W}/shots/{self.name}-{self.n:02d}-{what}.png")
    def find(self, w, kind, secs=12):
        t = time.time()
        while time.time() - t < secs:
            r = self.pg.evaluate(JS_FIND, [w, kind])
            if r: return r
            self.pg.wait_for_timeout(300)
        self.shot("no"); raise RuntimeError(f"на экране нет «{w}» ({kind}): {self.pg.inner_text('body')[:600]!r}")
    def press(self, w, own=True, secs=12):
        if own: self.word(w)
        x, y, _ = self.find(w, "button, a, .btn, #tabs *", secs); self.pg.wait_for_timeout(150); x, y, _ = self.find(w, "button, a, .btn, #tabs *"); self.pg.mouse.click(x, y); self.pg.wait_for_timeout(700)
    def tick(self, w, on=True, own=True):
        if own: self.word(w)
        x, y, c = self.find(w, "label")
        if c != on: self.pg.mouse.click(x, y); self.pg.wait_for_timeout(500)
        return c
    def text(self): return self.pg.inner_text("dialog[open]" if self.pg.locator("dialog[open]").count() else "body")
    def close(self): self.pg.keyboard.press("Escape"); self.pg.wait_for_timeout(600)
    def api(self, method, path, body=None):
        return self.pg.evaluate("""async ([m, p, b]) => { const r = await fetch('api/' + p, { method: m, headers: { 'Content-Type': 'application/json' }, body: b ? JSON.stringify(b) : undefined }); return { code: r.status, body: await r.text() }; }""", [method, path, body])
    def state(self): return json.loads(self.api("GET", "state")["body"])

class Sniff:
    """Кто открыл соединение: первые пакеты TCP и DNS на мосту. who(ip, с какого времени) → {адрес сервера: сколько}"""
    def __init__(self):
        self.rows = []; self.p = subprocess.Popen(["tcpdump", "-i", "vbr", "-nn", "-l", "-tt", "(tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn) or (udp and (dst port 443 or dst port 53))"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        threading.Thread(target=self._run, daemon=True).start()
    def _run(self):
        for l in self.p.stdout:
            m = re.match(r"([\d.]+) IP (\d+\.\d+\.\d+\.\d+)\.(\d+) > (\d+\.\d+\.\d+\.\d+)\.(\d+):", l)
            if m: self.rows.append((float(m[1]), m[2], m[4], int(m[5])))
    def who(self, ip, since, port=None):
        out = {}
        for t, s, d, p in list(self.rows):
            if t >= since and d == ip and (port is None or p == port): out[s] = out.get(s, 0) + 1
        return out
NAMES = {HERE: "здесь (напрямую)", FAR: "за границей (выход)"}
def cl(*a, timeout=60): return subprocess.run(["ip", "netns", "exec", "cl", "env", f"PATH={W}/bin:{os.environ['PATH']}", *a], capture_output=True, text=True, timeout=timeout)
def visit(sn, url, extra=()):
    t = time.time(); r = cl("curl", "-sS", "-o", "/dev/null", "-m", "20", "-w", "%{http_code} %{remote_ip} %{time_total}", *extra, url)
    code, ip = (r.stdout.split() + ["", ""])[:2]; time.sleep(0.6)
    return code, ip, sn.who(ip, t - 0.5, 443) if ip else {}, r.stderr.strip()[-160:]

CTX = {}
def login(b, ip, lang, info):
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 900}, locale={"en": "en-US", "ru": "ru-RU"}[lang], accept_downloads=True)
    pg = ctx.new_page(); pg.goto(info["url"], timeout=60000); u = UI(pg, lang, "far" if ip == FAR else "here")
    pg.fill("input[type=password]", info["pw"]); pg.keyboard.press("Enter"); pg.wait_for_selector("#tabs", timeout=30000); pg.wait_for_timeout(2500); return u

def install():
    """Быстрый старт: команда README, на все вопросы Enter. Обе машины разом."""
    cmd = re.search(r"(?m)^curl -fsSL https://raw\S+install\.sh \| bash$", README["en"])[0]
    assert cmd == re.search(r"(?m)^curl -fsSL https://raw\S+install\.sh \| bash$", README["ru"])[0]
    cmd = cmd.replace("https://raw.githubusercontent.com/r-slashslash/AWG-Router/main/install.sh", "http://198.51.100.1:8000/install.sh")
    out = {}
    def one(ip):
        t = time.time(); out[ip] = (*console(ip, ENVX + cmd), round(time.time() - t))
    th = [threading.Thread(target=one, args=(ip,)) for ip in (HERE, FAR)]
    [x.start() for x in th]; [x.join() for x in th]
    for ip in (HERE, FAR):
        lines, rc, secs = out[ip]; txt = "\n".join(lines)
        url = re.search(r"Link:\s+(https://\S+)", txt); pw = re.search(r"Password:\s+(\S+)", txt)
        res(rc == 0 and url and pw, f"install {ip}: the README command with Enter to every question", f"rc {rc}, {secs} s")
        CTX[ip] = {"url": url[1], "pw": pw[1], "lines": lines}; secrets.update({pw[1], url[1].rstrip("/").rsplit("/", 1)[1]})
        print(f"::add-mask::{pw[1]}"); print(f"::add-mask::{url[1].rstrip('/').rsplit('/', 1)[1]}")
    # последний экран против примера в README; порядок вопросов и строк — против показа установки
    want = [x for x in re.search(r"(?s)```\n(  AWG Router is ready.*?)```", README["en"])[1].split("\n") if x.strip()]
    got = CTX[HERE]["lines"]; tail = got[max(i for i, x in enumerate(got) if "AWG Router is ready" in x):]
    note("the last screen of the installer", " | ".join(x.strip() for x in tail if x.strip()))
    note("the same in README", " | ".join(x.strip() for x in want))
    sys.path.insert(0, f"{SRC}/tools/screenshots"); import gif
    g = lambda s: re.sub(r"\d+(\.\d+)*\S*", "#", re.sub(r"\[/?[bgc]?\]", "", s)).strip()
    A = [g(x) for x, _ in gif.INSTALL if g(x) and "═" not in x]; B = [g(x) for x in got if g(x) and "═" not in x]
    note("in the GIF but not in this install", [x for x in A if x not in B]); note("in this install but not in the GIF", [x for x in B if x not in A])
    json.dump({ip: {k: CTX[ip][k] for k in ("url", "pw")} for ip in CTX}, open(f"{W}/ctx.json", "w"))

def first(b, sn):
    """Первые шаги: «за границей» — README.md, «здесь» — README.ru.md."""
    far = login(b, FAR, "en", CTX[FAR]); CTX["far"] = far
    far.step("2. **Server.**"); note("far: a new panel says", far.pg.inner_text("header")[:200].replace("\n", " | "))
    far.press("Server"); far.pg.wait_for_timeout(1200); far.tick("The AmneziaWG server is on"); far.press("Save"); t = time.time()
    while time.time() - t < 90 and (far.state().get("servers") or {}).get("awg") != "on" and "awg" in (far.state().get("servers") or {}) and (far.state()["servers"]["awg"] in ("off", "down", "starting")): time.sleep(2)
    res(far.state()["servers"].get("awg") not in ("off", "down"), "en, step 2: Server → The AmneziaWG server is on → Save — the server runs", f"{far.state()['servers']} {round(time.time() - t)} s"); far.shot("server")
    far.step("3. **Exit.**"); far.press("Clients", own=False); far.press("Add client"); far.pg.fill("#n-name", "cascade"); far.shot("client")
    far.press("Create", own=False); far.pg.wait_for_selector("#c-dl", timeout=60000)
    with far.pg.expect_download() as d: far.pg.click("#c-dl")
    d.value.save_as(f"{W}/exit.conf"); conf = open(f"{W}/exit.conf").read(); note("the exit's .conf", conf); far.close()
    here = login(b, HERE, "ru", CTX[HERE]); CTX["here"] = here; note("here: a new panel says", here.pg.inner_text("header")[:200].replace("\n", " | "))
    here.step("3. **Выход.**"); here.press("Выходы"); here.press("Добавить выход"); here.pg.fill("#u-name", "За границей"); here.pg.fill("#u-conf", conf); here.shot("exit"); here.press("Добавить", own=False); t = time.time()
    while time.time() - t < 60 and not [u for u in here.state()["upstreams"] if (u.get("health") or u).get("ok") or "работает" in here.pg.inner_text("#main")]: time.sleep(1)
    res("работает" in here.pg.inner_text("#main"), "ru, step 3: «Выходы» → «Добавить выход» — the exit works while every server here is still off", f"{round(time.time() - t)} s; {here.pg.inner_text('#main')[:260]!r}")
    here.step("4. **Готовые правила.**"); here.press("Маршрутизация"); here.press("Готовые правила"); here.press("Применить для России"); here.pg.wait_for_timeout(6000); here.shot("ready")
    here.press("Блокировать сайты проверки IP"); here.pg.wait_for_timeout(9000); here.shot("ready2"); here.press("Закрыть", own=False); here.pg.wait_for_timeout(3000)
    note("ru, step 4: the rules", here.pg.inner_text("#main")[:900].replace("\n", " | ")); st = here.state()
    res(len(st["routing"]["rules"]) == 3, "ru, step 4: two rules of the country and one for IP checkers", [(r.get("outbound"), r.get("lists")) for r in st["routing"]["rules"]]); here.shot("routing")
    here.step("5. **Клиенты.**"); here.press("Клиенты"); here.press("Добавить клиента"); here.pg.fill("#n-name", "Телефон")
    res(here.find("Включить AmneziaWG", "label")[2], "ru, step 2 says «там уже отмечено «Включить AmneziaWG»» — ticked", ""); here.shot("add-client")
    here.press("Создать", own=False); here.pg.wait_for_selector("#c-dl", timeout=90000); here.pg.wait_for_timeout(1500); here.shot("qr")
    src = here.pg.get_attribute("img.qr", "src"); import base64, io, zxingcpp; from PIL import Image
    im = Image.open(io.BytesIO(base64.b64decode(src.split(",", 1)[1]))).convert("L"); big = Image.new("L", (im.width + 80, im.height + 80), 255); big.paste(im, (40, 40)); r = zxingcpp.read_barcodes(big)
    with here.pg.expect_download() as d: here.pg.click("#c-dl")
    d.value.save_as(f"{W}/phone.conf"); conf = open(f"{W}/phone.conf").read()
    res(bool(r) and r[0].text.strip() == conf.strip(), "ru, step 5: the QR code holds the client's config", f"{len(r)} code(s), {len(conf)} characters"); note("the phone's config", conf); here.close()
    up = tunnel("phone", "awg"); CTX["phone"] = up
    first_traffic(sn)

def tunnel(name, tool):
    conf = open(f"{W}/{name}.conf").read(); dns = re.search(r"(?m)^DNS\s*=\s*(.+)$", conf)
    open(f"{W}/{name[:12]}0.conf", "w").write(re.sub(r"(?m)^DNS\s*=.*\n", "", conf)); os.chmod(f"{W}/{name[:12]}0.conf", 0o600)
    if dns: open("/etc/netns/cl/resolv.conf", "w").write("".join(f"nameserver {x.strip()}\n" for x in dict.fromkeys(dns[1].split(","))))
    r = cl("env", "WG_QUICK_USERSPACE_IMPLEMENTATION=amneziawg-go", f"{tool}-quick", "up", f"{W}/{name[:12]}0.conf"); say(name, "up:", r.returncode, r.stderr[-300:].replace("\n", " | "))
    for _ in range(20):
        hs = cl(tool, "show", "all", "latest-handshakes").stdout.split()
        if hs and hs[-1] != "0": break
        time.sleep(1)
    res(bool(hs) and hs[-1] != "0", f"{name}: the device connects by the config from the panel ({tool})", f"DNS in the config: {dns[1] if dns else None}"); return f"{W}/{name[:12]}0.conf"
def down(path, tool): cl(f"{tool}-quick", "down", path); open("/etc/netns/cl/resolv.conf", "w").write("nameserver 8.8.8.8\n")

def first_traffic(sn, who="the phone"):
    for url, want in (("https://ya.ru/", HERE), ("https://www.rbc.ru/", HERE), ("https://example.com/", FAR), ("https://github.com/", FAR), ("https://www.wikipedia.org/", FAR)):
        code, ip, w, err = visit(sn, url)
        if not w: time.sleep(3); code, ip, w, err = visit(sn, url)
        res(set(w) == {want}, f"{who}: {url} goes {NAMES[want]}", f"HTTP {code}, opened by {[NAMES.get(x, x) for x in w]} {err}")
    for url in ("https://2ip.ru/", "https://whatismyip.com/", "https://api.ipify.org/", "https://ifconfig.me/", "https://ipinfo.io/", "https://yandex.ru/internet/"):
        code, ip, w, err = visit(sn, url)
        (note if "yandex" in url else lambda a, b: res(code == "000" or not code, a, b))(f"{who}: the IP checker {url} is closed", f"HTTP {code or '-'} {[NAMES.get(x, x) for x in w]} {err}")
    t = time.time() - 60; dns = {}
    for ts, s, d, p in sn.rows:
        if ts > t and p == 53 and s in NAMES: dns.setdefault((NAMES[s], d), 0); dns[(NAMES[s], d)] += 1
    note("plain DNS questions of the two servers in the last minute", dns)

def other(b, sn): wgsocks(b, sn); reverse(b, sn)
def wgsocks(b, sn):
    """«Другие способы подключения»: WireGuard и SOCKS5."""
    here, far = CTX["here"], CTX["far"]; down(CTX["phone"], "awg")
    # --- WireGuard: вместе с первым клиентом
    here.step("Рядом с AmneziaWG в панели"); here.press("Клиенты"); here.press("Добавить клиента"); here.pg.fill("#n-name", "Роутер"); here.pg.select_option("#n-p0", "wg")
    res(here.find("Включить WireGuard", "label")[2], "ru: «оставьте отмеченным «Включить WireGuard»» — ticked", ""); here.shot("wg"); here.press("Создать", own=False); here.pg.wait_for_selector("#c-dl", timeout=90000)
    with here.pg.expect_download() as d: here.pg.click("#c-dl")
    d.value.save_as(f"{W}/router.conf"); note("the WireGuard config", open(f"{W}/router.conf").read()); here.close()
    p = tunnel("router", "wg"); first_traffic(sn, "WireGuard router"); down(p, "wg")
    note("WireGuard: container and folder", ssh(HERE, "docker ps --format '{{.Names}} {{.Status}}'; ls /opt/awg-router/awg-server/wg /opt/awg-router/awg-server; lsmod | grep -E '^(wireguard|amneziawg)'"))
    here.press("Сервер"); here.pg.wait_for_timeout(1500); here.step("- После обновления с версии до 1.27.0"); here.press("WireGuard"); here.pg.wait_for_timeout(1000); res(here.find("Сервер WireGuard включён", "label")[2], "ru: «Сервер» → WireGuard → «Сервер WireGuard включён» is there and ticked", "")
    # --- SOCKS5
    here.press("Клиенты"); here.press("Добавить клиента"); here.pg.fill("#n-name", "Телеграм"); here.pg.select_option("#n-p0", "socks"); here.step("Рядом с AmneziaWG в панели")
    res(here.find("Включить SOCKS5", "label")[2], "ru: «Включить SOCKS5» — ticked", ""); here.press("Создать", own=False); here.pg.wait_for_selector("dialog[open] .connect", timeout=90000); here.pg.wait_for_timeout(1500); here.shot("socks")
    cl_ = next(c for c in here.state()["clients"] if c.get("proto") == "socks"); q = here.pg.evaluate("(k) => encodeURIComponent(k)", cl_["public_key"]); cfg = json.loads(here.api("GET", f"users/{q}/config")["body"])
    s = json.dumps(cfg); note("what the panel gives a SOCKS5 client", re.sub(r'("(?:password|login|user|pass)": ")[^"]+', r"\1…", s)[:500])
    txt = here.text(); url = re.search(r"socks5h?://([^:]+):([^@]+)@([\d.]+):(\d+)", s + txt)
    if url: lg, pw, host, port = url.groups()
    else:
        kv = {**cfg, **(cfg.get("socks") or {})}; lg, pw, host, port = kv.get("login"), kv.get("password"), kv.get("host") or HERE, kv.get("port")
    secrets.update({lg, pw}); CTX["socks"] = (lg, pw, host, int(port)); here.close(); time.sleep(3)
    def px(login, passw, src="5.45.100.2", site="https://example.com/"):
        r = cl("curl", "-sS", "-o", "/dev/null", "-m", "15", "--interface", src, "-w", "%{http_code} %{remote_ip}", "-x", f"socks5h://{login}:{passw}@{host}:{port}", site); return r.stdout.split()[0] if r.stdout else "", r.stderr.strip()[-140:]
    t = time.time(); a = px(lg, pw); time.sleep(1); w = {}
    for ts, sr, d_, p_ in sn.rows:
        if ts > t and p_ == 443 and sr in NAMES: w[NAMES[sr]] = w.get(NAMES[sr], 0) + 1
    res(a[0] == "200" and NAMES[FAR] in w, "SOCKS5: a program with proxy settings goes by the same rules (example.com through the exit)", f"{a} {w}")
    t = time.time(); a = px(lg, pw, site="https://ya.ru/"); time.sleep(1); w = {NAMES[sr] for ts, sr, d_, p_ in sn.rows if ts > t and p_ == 443 and sr in NAMES}; res(a[0] in ("200", "302") and w == {NAMES[HERE]}, "SOCKS5: ya.ru direct", f"{a} {w}")
    a = px(lg, pw, site="https://2ip.ru/"); res(a[0] in ("", "000"), "SOCKS5: 2ip.ru closed", a)
    # один и тот же неверный пароль — один раз; восемь разных — закрыт на 10 минут
    for _ in range(12): px(lg, "wrong-same")
    a = px(lg, pw); res(a[0] == "200", "README: the same wrong password sent again counts once (12 times — still open)", a)
    for i in range(7): px(lg, f"wrong-{i}")
    a = px(lg, pw); b2 = px(lg, pw, "5.45.100.3"); res(a[0] != "200" and b2[0] == "200", "README: 8 wrong passwords close the address, another address still gets in", f"same address {a}, another {b2}")
    # «Принимать подключения»: только из локальной сети
    here.press("Сервер"); here.pg.wait_for_timeout(1500); here.step("- Кто может подключиться"); here.press("SOCKS5"); here.pg.wait_for_timeout(1000)
    res(here.find("Из интернета", "label")[2] and here.find("Из локальной сети", "label")[2], "ru: both «Из интернета» and «Из локальной сети» are ticked at first", ""); here.tick("Из интернета", False); here.shot("accept"); here.press("Сохранить", own=False); time.sleep(12)
    a = px(lg, pw, "5.45.100.3"); loc = ssh(HERE, f"curl -s -o /dev/null -m 15 -w '%{{http_code}}' -x 'socks5h://{lg}:{pw}@127.0.0.1:{port}' https://example.com/")
    res(a[0] != "200" and loc.strip().startswith("200"), "README: «Из локальной сети» alone — nobody from the internet, a program on the server itself gets in", f"internet {a}, the server itself {loc.strip()[:80]}")
    note("SOCKS5: container, folder, rights", ssh(HERE, "docker ps --format '{{.Names}} {{.Status}}' | grep socks; stat -c '%A %U %n' /opt/awg-router/awg-server/socks /opt/awg-router/data/state.json"))
def reverse(b, sn):
    """«Сервер сам подключается к клиенту»: другой AWG Router."""
    here, far = CTX["here"], CTX["far"]; down(CTX["phone"], "awg")
    here.step("Для клиента AmneziaWG или WireGuard, который"); here.press("Клиенты"); here.press("Добавить клиента"); here.pg.fill("#n-name", "Другая панель"); here.press("Создать", own=False); here.pg.wait_for_selector("#c-dl", timeout=60000)
    here.word("Подключение"); here.tick("Сервер сам подключается к этому клиенту"); box = here.pg.locator("dialog[open] input[data-field=dial]").first; box.fill(f"{FAR}:51999"); here.shot("dial")
    for wd in ("Сохранить",):
        try: here.press(wd, own=False, secs=5)
        except RuntimeError as e: note("dial: how it is saved", str(e)[:300])
    here.pg.wait_for_timeout(2500)
    with here.pg.expect_download() as d: here.pg.click("#c-dl")
    d.value.save_as(f"{W}/rev.conf"); conf = open(f"{W}/rev.conf").read(); note("the new config", conf)
    res("ListenPort" in conf and "Endpoint" not in conf, "README: the new config has ListenPort and no address of the server", ""); here.close()
    far.step("For an AmneziaWG or WireGuard client that can't reach"); far.press("Exits"); far.press("Add exit"); far.pg.fill("#u-name", "Reverse"); far.pg.fill("#u-conf", conf); far.press("Add", own=False); t = time.time()
    while time.time() - t < 120 and "working" not in far.pg.inner_text("#main"): time.sleep(2)
    res("working" in far.pg.inner_text("#main"), "README: in another AWG Router the config goes into Exits → Add exit — the exit works, the server called by itself", f"{round(time.time() - t)} s {far.pg.inner_text('#main')[:300]!r}"); far.shot("reverse")

def lookfar(title):
    """Второй сервер: дорога ответов клиенту «cascade» (10.8.1.1), выход «Reverse»."""
    note(title + " — the second server", ssh(FAR, r"""for ns in host awg-router-net amnezia-awg2; do echo "== $ns"; if [ $ns = host ]; then X=""; else X="docker exec $ns"; fi
      $X ip -br a; $X ip rule; $X ip route show table all | grep -v 'table local' | grep -v fe80 | head -20; for d in 10.8.1.1 10.8.1.2 198.51.100.5 8.8.8.8; do echo "$d: $($X ip route get $d 2>&1 | head -1)"; done
      for t in awg wg; do $X $t show all latest-handshakes 2>/dev/null | awk '{print $1, substr($2,1,6), $3}'; $X $t show all endpoints 2>/dev/null | awk '{print $1, substr($2,1,6), $3}'; $X $t show all allowed-ips 2>/dev/null | awk '{print $1, substr($2,1,6), $3, $4}'; $X $t show all transfer 2>/dev/null | awk '{print $1, substr($2,1,6), $3, $4}'; done; done; date +%s; docker logs --tail 12 awg-router 2>&1 | cut -c1-200"""))
def check(b, sn):
    """Интернет у телефона после того, что сделали до этого."""
    p = tunnel("phone", "awg"); n = len(fails)
    for i, (url, want) in enumerate((("https://example.com/", FAR), ("https://ya.ru/", HERE), ("https://github.com/", FAR))):
        code, ip, w, err = visit(sn, url); res(code not in ("", "000") and set(w) == {want}, f"the phone after the phases before: {url} goes {NAMES[want]}", f"HTTP {code}, opened by {[NAMES.get(x, x) for x in w]} {err}")
    if len(fails) > n: SN.append(sn); look("the phone has no internet"); lookfar("the phone has no internet")
    st = CTX["here"].state(); note("what the first panel says about its exits", [(u["name"], {k: v for k, v in (u.get("health") or {}).items() if k in ("healthy", "ok", "why", "error", "since", "status")}) for u in st["upstreams"]]); note("its header", CTX["here"].pg.inner_text("header")[:160].replace("\n", " | "))
    down(p, "awg")

def mutual(b, sn):
    """Обычный (не обратный) выход со второго сервера на первый: «Добавить выход» с тем, что окно отметило само."""
    here, far = CTX["here"], CTX["far"]; down(CTX["phone"], "awg")
    here.press("Клиенты"); here.press("Добавить клиента"); here.pg.fill("#n-name", "Второй сервер"); here.press("Создать", own=False); here.pg.wait_for_selector("#c-dl", timeout=60000)
    with here.pg.expect_download() as d: here.pg.click("#c-dl")
    d.value.save_as(f"{W}/mut.conf"); here.close(); far.press("Exits"); far.press("Add exit"); far.pg.fill("#u-name", "Home"); far.pg.fill("#u-conf", open(f"{W}/mut.conf").read()); far.pg.wait_for_timeout(800)
    note("what the window ticked by itself", far.pg.evaluate("[...document.querySelectorAll('dialog[open] #u-rdef, dialog[open] #u-rdefs input')].map((x) => [(x.closest('label') || x).innerText || x.dataset.pp, x.checked])")); far.shot("mutual"); far.press("Add", own=False); time.sleep(8)
def circle(b, sn):
    """Я11б.15: второй сервер добавляет выходом первый, а сам уже его клиент. Что говорят окно и карточки на обоих."""
    here, far = CTX["here"], CTX["far"]; down(CTX["phone"], "awg")
    here.press("Клиенты"); here.press("Добавить клиента"); here.pg.fill("#n-name", "Второй сервер"); here.press("Создать", own=False); here.pg.wait_for_selector("#c-dl", timeout=60000)
    with here.pg.expect_download() as d: here.pg.click("#c-dl")
    d.value.save_as(f"{W}/mut.conf"); here.close()
    far.press("Exits"); far.press("Add exit"); far.pg.fill("#u-name", "Home"); far.pg.fill("#u-conf", open(f"{W}/mut.conf").read()); far.pg.wait_for_timeout(1500)
    ask = lambda x: x.pg.evaluate("""() => { const d = [...document.querySelectorAll('dialog[open]')].pop(); const l = d.querySelector('#u-loop');
      return { line: l && !l.hidden && l.getBoundingClientRect().height > 0 ? l.textContent : '', ticks: [...d.querySelectorAll('#u-rdef, #u-rdefs input')].map((e) => e.checked) }; }""")
    w = ask(far); far.shot("circle-window"); res("cascade" in w["line"] and not any(w["ticks"]), "the second server adds the first as its exit: the window names the client from that address, Default isn't ticked by itself", w)
    far.press("Add", own=False); time.sleep(12)
    card = lambda x: [e for e in x.pg.evaluate("() => [...document.querySelectorAll('#main .warn-text')].map((e) => e.textContent)") if "cascade" in e or "Второй сервер" in e]
    st = far.state(); note("the second server's default", st["routing"]["default"]); res(st["routing"]["default"] == "direct" and not card(far), "added as the window offered: no circle, the card is quiet", card(far))
    p = tunnel("phone", "awg"); CTX["phone"] = p; code, ip, w, err = visit(sn, "https://example.com/"); res(code == "200" and set(w) == {FAR}, "the phone works through the second server", f"{code} {w} {err}")
    uid = next(u["id"] for u in st["upstreams"] if u["name"] == "Home"); far.api("PUT", "routing", {"default": f"up:{uid}", "rules": st["routing"]["rules"]}); time.sleep(15)
    here.press("Выходы"); here.pg.wait_for_timeout(3000); far.pg.wait_for_timeout(3000); far.shot("circle-card"); here.shot("circle-card")
    a, c = card(far), card(here); code, _, w, err = visit(sn, "https://example.com/")
    res(len(a) == 1 and "cascade" in a[0] and len(c) == 1 and "Второй сервер" in c[0], "the circle is closed by hand: the cards of both servers say so", f"{a} {c}; the phone gets {code or '-'} {err}")
    c = next(x for x in here.state()["clients"] if x["name"] == "Второй сервер"); k = here.pg.evaluate("(k) => encodeURIComponent(k)", c["public_key"])
    r = here.api("PUT", f"clients/{k}", {"outbound": "direct"}); time.sleep(12); here.pg.wait_for_timeout(3000); code, _, w, err = visit(sn, "https://example.com/")
    res(r["code"] == 200 and not card(here) and code == "200", "as the line says: that client → Direct — its card is quiet and the phone works, both defaults stay", f"{r['code']} {card(here)}; the phone gets {code} {w} {err}")
    here.api("PUT", f"clients/{k}", {"outbound": "inherit"}); time.sleep(8); far.api("PUT", "routing", {"default": "direct", "rules": st["routing"]["rules"]}); time.sleep(12); far.pg.wait_for_timeout(3000)
    code, _, w, err = visit(sn, "https://example.com/"); res(not card(far) and code == "200", "the second server's default is Direct again: its card is quiet, the phone works", f"{card(far)} {code} {err}")
def loop(b, sn):
    """Два сервера — выходы друг друга: что видит человек минута за минутой, и чем это лечится."""
    here, far = CTX["here"], CTX["far"]; p = tunnel("phone", "awg"); t0 = time.time()
    note("defaults", [(n, x.state()["routing"].get("defaults") or x.state()["routing"].get("default")) for n, x in (("first", here), ("second", far))])
    def row():
        code, ip, w, err = visit(sn, "https://example.com/"); out = [f"{round(time.time() - t0)}s phone {code or '-'}"]
        for n, x in (("first", here), ("second", far)):
            st = x.state(); out.append(n + " " + x.pg.inner_text("header")[:130].replace("\n", " ") + " | " + "; ".join(f"{u['name']}: {(u.get('health') or {}).get('healthy')} {json.dumps({k: v for k, v in (u.get('health') or {}).items() if k not in ('healthy', 'since', 'last')}, ensure_ascii=False)[:120]}" for u in st["upstreams"]))
        note("minute by minute", " || ".join(out)); return code
    def default(x, d, rules=None):
        rt = x.state()["routing"]; r = x.api("PUT", "routing", {"default": d, "rules": rt["rules"] if rules is None else rules}); time.sleep(4); return r["code"]
    def till(secs):
        t = time.time()
        while time.time() - t < secs:
            if row() == "200": return round(time.time() - t)
            time.sleep(4)
    back = far.state()["routing"]["default"]; [(row(), time.sleep(10)) for _ in range(2)]
    say("the second server's default → Direct", default(far, "direct")); g = till(120); res(g is not None, "the second server's default is Direct again — the phone is back", f"{g} s")
    # без правил страны у первого: проверке «за выходом» никто не отвечает напрямую — заметит ли панель
    say("the first server without rules", default(here, here.state()["routing"]["default"], [])); g = till(60); say("the phone without rules", g); say("the loop again", default(far, back))
    for _ in range(11): row(); time.sleep(12)
    for n, x in (("first", here), ("second", far)): note(f"events of the {n} panel", x.pg.evaluate("() => fetch('api/events').then((r) => r.text()).catch(() => '')")[-700:])
    say("Direct once more", default(far, "direct")); g = till(200); res(g is not None, "and back once more", f"{g} s"); down(p, "awg")

def cmds(b, sn):
    """Таблица команд README, SECURITY, форма issue, SSH-туннель."""
    out = ssh(HERE, "awg-router info"); res("Link:" in out and CTX[HERE]["pw"] in out, "awg-router info: the link and password", " | ".join(out.split("\n"))[:600])
    v1, v2 = ssh(HERE, "cat /opt/awg-router/app/version.py"), ssh(HERE, "grep VERSION /opt/awg-router/app/version.py"); res("1.27.0" in v1 and "1.27.0" in v2, "SECURITY.md and the issue form: the version commands", f"{v1.strip()[-120:]!r} / {v2.strip()!r}")
    note("the logs README names", ssh(HERE, "ls -la /opt/awg-router/data/*.log 2>&1; docker logs --tail 3 awg-router 2>&1 | cut -c1-160; timeout 5 awg-router logs 2>&1 | tail -2 | cut -c1-160"))
    out = ssh(HERE, "awg-router restart", 200); res("Link:" in out, "awg-router restart", out[-300:].replace("\n", " | ")); time.sleep(15)
    # пароль сменили в панели — что покажет info («awg-router info покажет их снова»)
    here = login(b, HERE, "ru", CTX[HERE]); r = here.api("POST", "password", {"new": "Parol-Iz-Paneli-11b", "current": CTX[HERE]["pw"]}); note("the password changed in the panel", r["code"]); secrets.add("Parol-Iz-Paneli-11b")
    out = ssh(HERE, "awg-router info"); note("awg-router info after the password was changed in the panel", " | ".join(x.strip() for x in out.split("\n") if x.strip()))
    out = ssh(HERE, "awg-router password", 120); m = re.search(r"Password:\s+(\S+)", out); secrets.add(m[1] if m else "-"); print(f"::add-mask::{m[1] if m else 'nothing-here'}"); res(bool(m) and m[1] != "changed", "awg-router password: a new random one", " | ".join(x.strip() for x in out.split("\n") if x.strip())[:400]); CTX[HERE]["pw"] = m[1] if m else ""
    note("awg-router 2fa-off", ssh(HERE, "awg-router 2fa-off")); note("an unknown command", ssh(HERE, "awg-router help"))
    lines, rc = console(HERE, "awg-router reconfigure", {"How will you open the panel": "2"}, 900); txt = "\n".join(lines)
    note("awg-router reconfigure → SSH only, the last screen", " | ".join(x.strip() for x in lines[-16:] if x.strip()))
    m = re.search(r"ssh -N -L (\d+):127\.0\.0\.1:(\d+)\S* .*?(\S+@\S+)", txt); u = re.search(r"(http://127\.0\.0\.1:\d+/\S+)", txt)
    res(bool(m and u), "SSH tunnel: awg-router info gives the exact command and address", "")
    if m and u:
        rd = re.search(r"(?m)^ssh -N -L PORT:127\.0\.0\.1:PORT root@SERVER_IP$", README["en"])[0]; cmd = rd.replace("PORT", m[1], 1).replace("PORT", m[2], 1).replace("SERVER_IP", HERE)
        p = subprocess.Popen(["ssh", *KEY, *shlex.split(cmd)[1:]]); time.sleep(5)
        r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "10", u[1]], capture_output=True, text=True); o = subprocess.run(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "-m", "6", f"https://{HERE}:{m[2]}/"], capture_output=True, text=True)
        res(r.stdout == "200" and o.stdout == "000", "README's ssh command opens the panel, from the internet it is closed", f"through the tunnel {r.stdout}, from outside {o.stdout}"); p.terminate()

DIG = r"""python3 - <<'P'
import socket,struct,time
q=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
for a in ("10.8.1.0","10.8.1.1"):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(4); t=time.time()
    try: s.sendto(q,(a,53)); d,f=s.recvfrom(900); print(a,"answer",len(d),"rcode",d[3]&15,"answers",d[7],"from",f[0],round(time.time()-t,2),"s")
    except Exception as e: print(a,"no answer:",e)
P"""
def look(title):
    """Что с именами и дорогой клиента: сам сервер, клиент, правила."""
    note(title + " — on the server", ssh(HERE, "ss -Hlunp | grep -w 53; ip route show table local | grep '10.8.1'; ip route get 10.8.1.0; ip rule; nft list ruleset 2>/dev/null | grep -n -E 'dport 53|10.8.1' | head -30; " + DIG))
    note(title + " — tunnels and exits", ssh(HERE, "for x in awg wg; do $x show all latest-handshakes 2>/dev/null | awk '{print $1, $2 ~ /=/ ? substr($2,1,6) : \"-\", $3}'; $x show all endpoints 2>/dev/null | awk '{print $1, substr($2,1,6), $3}'; done; date +%s; ip -br a; ip route show table all | grep -v 'table local' | grep -E 'awg|10\\.8|51820|100[0-9]' | head -20; docker logs --tail 25 awg-router 2>&1 | cut -c1-220"))
    r = cl("bash", "-c", DIG); note(title + " — from the phone", r.stdout + r.stderr); r = cl("bash", "-c", "ip -4 addr show dev phone0; ip route get 10.8.1.0; ping -c2 -W2 10.8.1.0 | tail -3; ping -c2 -W2 1.1.1.1 | tail -3; cat /etc/resolv.conf"); note(title + " — the phone's network", r.stdout + r.stderr)
    for u in ("https://1.1.1.1/", "https://77.88.8.8/"): note(title + " — by address", (u, visit(SN[0], u, ("-k",))))
SN = []
def hostmode(b, sn):
    """«AmneziaWG на хосте»: перенос командой reconfigure, пути, служба, сброс правил, остановка командой, SaveConfig."""
    lines, rc = console(HERE, "awg-router reconfigure", {"What should the panel manage": "#Move this server to the host", "How will you open the panel": "1"}, 1200)
    note("reconfigure → host: the last screen", f"rc {rc} " + " | ".join(x.strip() for x in lines[-14:] if x.strip()))
    o = ssh(HERE, "ls -la /etc/amnezia/amneziawg/awg0.conf; systemctl is-active awg-quick@awg0 awg-router-wg; command -v awg awg-quick amneziawg-go; docker ps --format '{{.Names}}'; ip -br a | grep -E 'awg|wg'; grep -n PostUp /etc/amnezia/amneziawg/awg0.conf | cut -c1-120"); note("the host after the move", o)
    if "awg0.conf" not in o or "No such" in o: res(False, "README: awg-router reconfigure moves the server from its container to the host", o[:400]); return
    SN.append(sn); p = tunnel("phone", "awg"); look("right after the move"); time.sleep(30); look("half a minute later"); lookfar("half a minute later"); code, ip, w, err = visit(sn, "https://example.com/"); res(code == "200" and set(w) == {FAR}, "README: the same keys, port and clients — the phone's old config works on the host", f"HTTP {code} {[NAMES.get(x, x) for x in w]} {err}")
    def back(what, cmd, secs=60):
        ssh(HERE, cmd); t = time.time(); n = None
        while time.time() - t < secs:
            c, _, w, _ = visit(sn, "https://example.com/")
            if c == "200" and set(w) == {FAR}: n = round(time.time() - t, 1); break
            time.sleep(1)
        res(n is not None, what, f"{n} s")
    back("README: nft flush ruleset — the panel puts its rules and the NAT back within seconds", "nft flush ruleset")
    back("README: systemctl stop awg-quick@awg0 — the panel starts it again within seconds", "systemctl stop awg-quick@awg0")
    ssh(HERE, "sed -i 's/^\\[Interface\\]/[Interface]\\nSaveConfig = true/' /etc/amnezia/amneziawg/awg0.conf"); u = login(b, HERE, "ru", {**CTX[HERE], "url": CTX[HERE]["url"]}) if True else None
    u.press("Клиенты"); u.press("Добавить клиента"); u.pg.fill("#n-name", "SaveConfig"); u.press("Создать", own=False); u.pg.wait_for_timeout(5000); res("SaveConfig" not in ssh(HERE, "grep -c '^SaveConfig' /etc/amnezia/amneziawg/awg0.conf; grep '^SaveConfig' /etc/amnezia/amneziawg/awg0.conf"), "README: a SaveConfig = true line is gone when the panel writes the config", "")
    look("at the end"); note("the panel about itself", ssh(HERE, "tail -n 60 /opt/awg-router/data/awg-router.log | cut -c1-220; docker logs --tail 20 awg-router 2>&1 | cut -c1-200"))
    down(p, "awg")

def back126(b, sn):
    """Возврат на прошлую версию командой README, потом вперёд."""
    c = re.search(r"(?m)^AWGR_SRC_URL=https://github\S+ awg-router update$", README["en"])[0].replace("vX.Y.Z", "v1.26.0")
    lines, rc = console(FAR, c, None, 1500); note("back to 1.26.0: the last lines", f"rc {rc} " + " | ".join(x.strip() for x in lines[-14:] if x.strip())); v = ssh(FAR, "grep VERSION /opt/awg-router/app/version.py; docker ps --format '{{.Names}} {{.Status}}'")
    res("1.26.0" in v and rc == 0, "README: the rollback command as it is written", v)
    lines, rc = console(FAR, ENVX + "awg-router update", None, 1500); v = ssh(FAR, "grep VERSION /opt/awg-router/app/version.py; docker ps --format '{{.Names}} {{.Status}}'"); res("1.27.0" in v and rc == 0, "and awg-router update forward again", v)

def remove(b, sn):
    """Удаление: оба ответа «убрать» — что осталось; README: Docker остаётся."""
    before = ssh(FAR, "ls /etc/modules-load.d /etc/apt/sources.list.d /etc/sysctl.d; lsmod | grep -c amneziawg; ufw status 2>/dev/null | head -20")
    lines, rc = console(FAR, "awg-router uninstall", {"Type yes": "yes", "what should happen": "#Remove"}, 900); note("uninstall, both Remove", f"rc {rc} " + " | ".join(x.strip() for x in lines[-22:] if x.strip()))
    o = ssh(FAR, "ls -d /opt/awg-router 2>&1; docker ps -a --format '{{.Names}}'; docker images --format '{{.Repository}}:{{.Tag}}'; docker network ls --format '{{.Name}}'; ls /etc/modules-load.d /etc/apt/sources.list.d /etc/sysctl.d; lsmod | grep amneziawg; dkms status 2>/dev/null; command -v awg-router docker; nft list tables; ip -br a; ls -d /etc/amnezia /var/lib/awg-router 2>&1")
    note("before", before); note("what is left", o); res("cannot access '/opt/awg-router'" in o and "awg" not in "".join(re.findall(r"(?m)^(?:awg-router\S*|amnezia-awg\S*)$", o)) and "/docker" in o, "README: Remove for both — the panel, its servers and folder are gone, Docker stays", "")

PH = [("first", first), ("other", other), ("wgsocks", wgsocks), ("reverse", reverse), ("mutual", mutual), ("circle", circle), ("loop", loop), ("check", check), ("cmds", cmds), ("host", hostmode), ("back", back126), ("remove", remove)]
def main():
    if "first" in sys.argv[-1] or "all" in sys.argv[-1]: pass
    want = set((sys.argv[1] if len(sys.argv) > 1 else "all").split(","))
    install(); sn = Sniff()
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome", args=["--no-sandbox"])
        for name, fn in PH:
            if ("all" not in want and name not in want) or ("all" in want and name in ("wgsocks", "reverse", "mutual", "circle", "loop", "check")): continue
            say("=====", name)
            if name == "host" and CTX.get("phone"): down(CTX["phone"], "awg")
            try: fn(b, sn)
            except Exception as e:  # noqa: BLE001
                traceback.print_exc(limit=4, file=sys.stdout) if False else print(hide("".join(traceback.format_exception(e)))[-2500:], flush=True); res(False, f"phase {name} did not finish", str(e)[:400])
        b.close()
    print("ALL PASS" if not fails else "SOME FAIL: " + hide("; ".join(fails)))
try: main()
except Exception as e:  # noqa: BLE001
    print(hide("".join(traceback.format_exception(e)))[-3000:]); print("SOME FAIL: the stand itself")

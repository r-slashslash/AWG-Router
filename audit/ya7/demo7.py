"""Демо-панель кода проверки с НАСТОЯЩЕЙ программой входа SOCKS5: python3 demo7.py <код> <порт панели> <порт прокси>. Пароль — demo.
Подсеть пользователей — 127.10.3.0/24 (к ней привязываются без настройки сети). Вид «Сервера» — настоящий socks_view."""
import contextlib, json, os, subprocess, sys, tempfile, threading, time
CODE, PP, SP = os.path.abspath(sys.argv[1]), sys.argv[2], int(sys.argv[3]); D = tempfile.mkdtemp(prefix="demo7-"); HD = D + "/socks"
os.environ.update(DRY_RUN="1", PANEL_PASSWORD="demo", DATA_DIR=D + "/data", PANEL_PORT=PP, PUBLIC_HOST="203.0.113.7", AWGR_SOCKS_HOST_DIR=HD, PANEL_BIND="127.0.0.1"); os.makedirs(D + "/data"); os.makedirs(HD, 0o700)
sys.path.insert(0, CODE); os.chdir(CODE)
from app import awgserver, config, protos, socksbox, system, users
config.HOST_ROOT = ""
open(HD + "/socks.conf", "w").write(f"[Interface]\nAddress = 127.10.3.1/24\nListenPort = {SP}\n"); open(HD + "/clientsTable", "w").write("[]")
from app.engine import server as es
from app import panel
e = panel.engine; t = e._fake
prog = {"p": None}
def cfg(st): return socksbox.program_config(HD, socksbox.read_conf(HD), ["1.1.1.1"], protos.socks_accept(st), ["127.0.0.1"], ["203.0.113.7"])
def sync(self, tt, st):
    on = protos.is_on(st, "socks")
    if on and (prog["p"] is None or prog["p"].poll() is not None):
        socksbox.sync_program(HD, cfg(st)); prog["p"] = subprocess.Popen([sys.executable, "-m", "app.socksinput", "--conf", HD + "/run/input.json", "--ctl", HD + "/run/ctl.sock", "--log", HD + "/run/socks.log"], cwd=CODE)
        for _ in range(50):
            time.sleep(0.1)
            with contextlib.suppress(OSError, ValueError): socksbox.control(HD, {"op": "stats"}); break
    if not on and prog["p"] is not None: prog["p"].terminate(); prog["p"].wait(); prog["p"] = None
    tt.socks = system.SocksTarget(config.SOCKS_NAME, prog["p"].pid, HD, "s1") if on else None
    tt.socks_net = "127.10.3.0/24" if on else None; tt.socks_files = socksbox.files(HD) if on else None; tt.socks_lay = None
    if on:
        port = socksbox.read_conf(HD).port
        if socksbox.sync_program(HD, cfg(st)): socksbox.control(HD, {"op": "reload"})
        got = self._socks_heard(socksbox.control(HD, {"op": "stats"}))
        if not socksbox.port_ok(got, port): socksbox.hand_port(HD, port, tuple(socksbox.socksinput.extra_ports(port)), got)
        self._socks_ask_seen(HD) if getattr(self, "led", None) else None
es.ServerMixin._sync_socks_input = sync; es.ServerMixin.socks_open = lambda self: True
def as_router(f):
    def w(self, *a, **k):
        tt = self.e.target or t; was = tt.kind; tt.kind = "router"
        try: return f(self, *a, **k)
        finally: tt.kind = was
    return w
for n in ("socks_view", "update_socks"): setattr(users.ServerManager, n, as_router(getattr(users.ServerManager, n)))
socksbox.exists = lambda: False
threading.Thread(target=lambda: (time.sleep(1.5), e.store.mutate(lambda s: protos.edit(s, "socks").update({"on": True}))), daemon=True).start()
from app import main
sys.exit(main.run() if hasattr(main, "run") else main.main())

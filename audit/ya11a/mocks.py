"""Подмена ответа /api/state: состояния, которых у демо-панели не бывает. Имя → функция(состояние) на месте."""
import time, copy
NOW = time.time()
LONGX = "Нидерланды — основной сервер каскада 40з"      # 40 знаков — предел имени выхода
def msg(k, **p): return {"$t": k, "p": p}
def _tls(s, **kw): s["panel"]["tls"].update({"mode": "letsencrypt", "source": "letsencrypt", "active": "letsencrypt", "expires": NOW + 80 * 86400, "host": "panel.example.com", "domain": "panel.example.com"}, **kw); s["panel"]["url"] = "https://panel.example.com:8900/a1b2c3/"
def _off(s, tg="exists"): pass
def base(s): s["demo"] = False
def tlsok(s): _tls(s)
def tlscf(s): _tls(s, challenge="cloudflare", cf_token=True)
def tls80(s): _tls(s, active="selfsigned", expires=None, error=msg("tls.port80", server="nginx"), port80={"kind": "file", "process": "nginx", "where": "docker", "container": "web-frontend-1"})
def tlsweb(s): _tls(s, web={"kind": "file", "process": "nginx", "where": "host", "file": "/etc/nginx/conf.d/awg-router-acme.conf"})
def tlscustom(s): _tls(s, source="custom", active="custom", cert="/etc/letsencrypt/live/panel.example.com/fullchain.pem", key="/etc/letsencrypt/live/panel.example.com/privkey.pem", expires=NOW + 400 * 86400)
def tlsexp(s): _tls(s, expires=NOW + 86400, error="acme: error: 403 :: urn:ietf:params:acme:error:unauthorized :: 203.0.113.5: Invalid response from http://panel.example.com/.well-known/acme-challenge/abcdefghijk: 404")
def ssh(s): s["panel"]["access"] = "ssh"; s["panel"]["url"] = "http://127.0.0.1:8900/"
def update(s): s["version"].update(latest="1.28.0", available=True)
def updfail(s): s["version"].update(latest="1.28.0", available=True, update={"state": "failed", "to": "1.28.0", "from": "1.27.0", "started": NOW, "exit": 1})
def updrun(s): s["version"].update(latest="1.28.0", available=True, update={"state": "running", "to": "1.28.0", "from": "1.27.0", "started": NOW})
def updcli(s): s["version"].update(update={"state": "running", "cli": True})
def notarget(s): s["target"] = None; s["target_error"] = msg("sys.no_container"); s["servers"]["awg"] = "down"
def nocreated(s): s["target"].update(exists=False, kind="host")
def alloff(s): s["protos_on"] = []; s["all_off"] = True; s["servers"] = {"awg": "off", "wg": "off", "socks": "off"}; s["target"]["off"] = True
def wgdown(s): s["server_problem"] = msg("srv.no_wg"); s["servers"]["wg"] = "down"
def applyerr(s): s["engine"]["last_error"] = msg("err.nft_wmem", cmd="sysctl -w net.core.wmem_max=8388608", keep="/etc/sysctl.d/90-awg-router.conf")
def starting(s): s["phase"] = "starting"
def srvrestart(s): s["phase"] = "server_restart"
def srvdown(s): s["phase"] = "server_down"
def engsw(s): s["phase"] = "engine"
def onlyawg(s):
    s["protos_on"] = ["awg"]; s["servers"] = {"awg": "on", "wg": "off", "socks": "off"}; s["routing"]["protos"] = {}
def tgerr(s): s["settings"]["telegram"].update(enabled=True, token_set=True, token_hint="123456:AA…xyz", chat_id="-1001234567890", control=True, clients=True, backup="weekly", backup_pw_set=True, backup_last=NOW - 3 * 86400, backup_error=msg("err.tg_failed", error="Bad Request: chat not found")); s["notify_error"] = msg("err.tg_failed", error="Bad Request: chat not found"); s["notify_pending"] = 7; s["tg_bot"].update(state="error", error=msg("err.tg_conflict"), last=NOW - 4000, skew=240, linked=3, username="my_vpn_bot"); s["tg_path"] = s["upstreams"][0]["name"] if s["upstreams"] else None
def tgok(s): s["settings"]["telegram"].update(enabled=True, token_set=True, token_hint="123456:AA…xyz", chat_id="123456789", control=True, clients=True); s["tg_bot"].update(state="ok", error=None, last=NOW - 60, username="my_vpn_bot", linked=2)
def strict(s): s["sni"].update(strict=True, error=msg("sni.start_failed", detail="[Errno 98] Address already in use"))
def snierr(s): s["sni"].update(error=msg("sni.start_failed", detail="[Errno 98] Address already in use"))
def eng(kind, **m):
    def f(s): s["awg_engine"].update(notice=kind, server="go", **({"module": m} if m else {}))
    return f
def engrun(s): s["awg_engine"].update(install={"state": "running"}, server="go", module={"loaded": False, "version": None, "ok": False})
def nofit(s): s["awg_engine"].update(fit=False, fit_why=msg("eng.fit_container", virt="openvz"), server="go", module={"loaded": False, "version": None, "ok": False})
def forced(s): s["awg_engine"].update(forced="kernel", fallback=msg("eng.fallback", error="RTNETLINK answers: Operation not supported"))
def acctoff(s): s["acct"] = {"state": "error", "error": "Error: Could not process rule: No such file or directory"}; s["rule_traffic"]["state"] = "off"; s["shaping"] = {"state": "error", "error": msg("sh.no_ifb", detail="RTNETLINK answers: Operation not supported")}; s["rule_traffic"]["limits"] = False
def exits(s):
    u = s["upstreams"]
    u[0].update(enabled=False); u[1].update(health={"state": "error", "healthy": False, "error": msg("cfg.endpoint_resolve", host="vpn.example.net")}, over_quota=True, quota_action="direct")
    r = copy.deepcopy(u[2]); r.update(id="rev1", num=4, name="Дом (обратный)", kind="awg", listen_port=51821, endpoint=None, health={"state": "connecting", "healthy": False}, own_list=None, refs=[], call="198.51.100.7"); u.append(r)
    r2 = copy.deepcopy(r); r2.update(id="rev2", num=5, name="Office", health={"state": "up", "healthy": True, "handshake_age": 30, "rx": 10**9, "tx": 10**8}); u.append(r2)
def longnames(s):
    m = "Очень_длинное_имя_клиента_без_пробелов_на_шестьдесят_знаков_12"
    for i, x in enumerate(s["upstreams"]): x["name"] = [LONGX, "VeryLongExitNameWithoutAnySpacesAtAll4040", "Germany (Frankfurt am Main, Hetzner) #12"][i % 3]
    for i, c in enumerate(s["clients"]):
        if not c.get("client"): c["name"] = m[:58] + str(i)
    for g in (s.get("groups") or {}).values(): g["name"] = "Анна Константинопольская-Преображенская (телефон, ноутбук, ТВ)"
    s["settings"]["panel_name"] = "Панель «Каскад Москва — Амстердам» №1234"
def lists(s):
    ls = s["lists"]
    ls[0].update(count=0, error=msg("list.fetch_failed", detail="HTTP Error 404: Not Found")); 
    if len(ls) > 1: ls[1].update(count=0, error=None)
    if len(ls) > 2: ls[2].update(busy=True, count=0)
def addrs(s):
    A = s["addrs"]
    A["out"] = [{"ip": "198.51.100.7", "state": "ok", "seen": "198.51.100.7", "cc": "NL", "error": None, "ours": True, "removed": False, "inside": False},
                {"ip": "198.51.100.8", "state": "failed", "seen": None, "cc": None, "error": msg("addr.no_internet", detail="timed out"), "ours": True, "removed": False, "inside": False},
                {"ip": "198.51.100.9", "state": "checking", "seen": None, "cc": None, "error": None, "ours": False, "removed": False, "inside": False}]
    A["in"] = [{"ip": "203.0.113.5", "state": "ok", "seen": None, "cc": None, "error": None, "ours": False, "removed": False, "inside": False},
               {"ip": "198.51.100.20", "state": "bad", "seen": None, "cc": None, "error": msg("addr.taken"), "ours": True, "removed": True, "inside": False}]
    A["uses"] = {"system": {"direct": [{"$t": "ra.p_default", "p": {}}], "direct_n": 1, "exits": ["Netherlands", "Germany"]}, "198.51.100.7": {"direct": [{"$t": "ra.p_rule", "p": {"n": 2, "name": "Office"}}, {"$t": "ra.p_client", "p": {"client": "Dad"}}], "direct_n": 6, "exits": ["USA proxy"]}}
    ch = ["203.0.113.5", "198.51.100.20", "vpn.example.com", "2001:db8:1234:5678:90ab:cdef:1234:5678"]
    s["hosts"]["choices"] = ch
    for p in s["hosts"]["by_proto"].values(): p["choices"] = ch; p["extra"] = ch[1:]
    s["hosts"]["ports"] = {"198.51.100.20": {"awg": 443, "wg": 51820, "err": {"awg": msg("srv.port_busy", port=443)}}, "vpn.example.com": {"relay": True}}
def noexits(s): s["upstreams"] = []; s["routing"].update(default="direct", rules=[], protos={}, balance={"on": False, "skip": []}); s["proto_effective"] = {p: "direct" for p in s["proto_effective"]}
def noclients(s): s["clients"] = []; s["groups"] = {}
def neverseen(s):
    for c in s["clients"]: c["live"] = None
MOCKS = {k: v for k, v in list(globals().items()) if callable(v) and not k.startswith("_") and k not in ("msg", "eng")}
for k, m in (("offer", {"loaded": False, "version": None, "ok": False}), ("old", {"loaded": True, "version": "1.0.20241112", "ok": False}), ("lost", {}), ("disabled", {}), ("restart", {}), ("installing", {})): MOCKS["eng_" + k] = eng(k, **m)

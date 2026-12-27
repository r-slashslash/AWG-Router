"""Сертификат панели на настоящем lego и своём Let's Encrypt (pebble): все дороги и сбои. Root, машина GitHub, панель уже стоит (AWGR_ACCESS=public).
python3 acme.py <сценарии через запятую | all>"""
import glob, shutil, threading
from common import *
W = "/root/ya10"
os.makedirs(W, exist_ok=True)
IP = re.search(r"src (\S+)", sh("ip", "route", "get", "1.1.1.1").stdout)[1]
HIDE.append(IP)
PEB = "ghcr.io/letsencrypt/pebble:latest"


def pebble(validity=518400):
    sh("docker", "rm", "-f", "pebble", check=False)
    c = {"pebble": {"listenAddress": "0.0.0.0:14000", "managementListenAddress": "127.0.0.1:15000", "certificate": "/c/cert.pem", "privateKey": "/c/key.pem", "httpPort": 80, "tlsPort": 443, "ocspResponderURL": "",
                    "externalAccountBindingRequired": False, "retryAfter": {"authz": 1, "order": 1}, "profiles": {"default": {"description": "90 d", "validityPeriod": 7776000}, "shortlived": {"description": "6 d", "validityPeriod": validity}}}}
    json.dump(c, open(f"{W}/peb.json", "w"))
    sh("docker", "run", "-d", "--name", "pebble", "--network", "host", "-e", "PEBBLE_VA_NOSLEEP=1", "-e", "PEBBLE_WFE_NONCEREJECT=0", "-e", "PEBBLE_AUTHZREUSE=0", "-v", f"{W}:/c:ro", PEB, "-config", "/c/peb.json", "-dnsserver", "127.0.0.1:53053")
    if wait_port(14000, 60) is None:
        note(sh("docker", "logs", "pebble", check=False).stderr[-600:]); raise SystemExit("pebble")


def prep():
    title("подготовка")
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{W}/ca.key", "-out", f"{W}/ca.pem", "-days", "9", "-subj", "/CN=ya10 root", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for n, san in (("cf", "DNS:api.cloudflare.com"), ("peb", f"IP:127.0.0.1,IP:{IP},DNS:localhost")):
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{W}/{n}.key", "-out", f"{W}/{n}.csr", "-subj", f"/CN={n}")
        open(f"{W}/e", "w").write(f"subjectAltName={san}\n")
        sh("openssl", "x509", "-req", "-in", f"{W}/{n}.csr", "-CA", f"{W}/ca.pem", "-CAkey", f"{W}/ca.key", "-CAcreateserial", "-days", "9", "-out", f"{W}/{n}.pem", "-extfile", f"{W}/e")
    shutil.copy(f"{W}/peb.pem", f"{W}/cert.pem"); shutil.copy(f"{W}/peb.key", f"{W}/key.pem"); sh("chmod", "-R", "a+rX", W)
    subprocess.Popen([sys.executable, os.path.dirname(os.path.abspath(__file__)) + "/fakes.py", IP], stdout=open(f"{W}/fakes.log", "w"), stderr=subprocess.STDOUT, start_new_session=True)
    assert wait_port(53, 20) is not None, open(f"{W}/fakes.log").read()[-400:]
    open("/etc/hosts", "a").write(f"\n{IP} panel.ya10.test web.ya10.test\n127.0.0.2 api.cloudflare.com\n")
    pebble()
    shutil.copy(f"{W}/ca.pem", f"{DIR}/data/ya10-ca.pem")
    set_env(ACME_SERVER=f"https://{IP}:14000/dir", LEGO_CA_CERTIFICATES="/data/ya10-ca.pem", PUBLIC_HOST=IP)
    up()
    note(f"порт панели открылся через {wait_port(int(env()['PANEL_PORT']))} с")


A = lambda: Api()
tls = lambda a: a("GET", "state")["panel"]["tls"]


def fresh():
    """Как после выключенной недели: сертификата нет."""
    shutil.rmtree(f"{DIR}/data/acme/certificates", ignore_errors=True)


def restart_time(what, kill=None):
    P = int(env()["PANEL_PORT"])
    sh("docker", "stop", "awg-router", check=False); t0 = time.time(); sh("docker", "start", "awg-router")
    s = wait_port(P, 900)
    note(f"{what}: порт панели открылся через {s} с после запуска")
    return s


def line(a):
    T = tls(a); c = cert(a.port)
    m = T["error"]
    return f"active={T['active']} source={T['source']} busy={T['busy']} port80={bool(T['port80'])} web={T['web'] and (T['web']['kind'], T['web']['where'])} error={json.dumps(m, ensure_ascii=False)[:260] if m else None}; отдаёт: {c}"


def settled(a, secs=300):
    t = time.time()
    while time.time() - t < secs:
        T = tls(a)
        if not T["busy"]: return round(time.time() - t, 1)
        time.sleep(1)


def s_ip():
    title("порт 80 свободен: сертификат на IP")
    a = A(); settled(a); note(line(a)); c = cert(a.port)
    res("Pebble" in c[0] and IP in c[1] and tls(a)["active"] == "letsencrypt", "настоящий lego получил сертификат на IP по порту 80", c)
    res(4 * 86400 < c[2] <= 518400 + 60, "срок — 6 дней (профиль shortlived)", c[2] // 3600)
    ser = lambda: sh("bash", "-c", f"openssl x509 -in $(ls {DIR}/data/acme/certificates/*.crt | grep -v issuer) -noout -serial").stdout.strip()
    s0 = ser(); r = a("POST", "tls/renew", {}); s1 = ser(); r2 = a("POST", "tls/renew", {}); s2 = ser(); res(r["ok"] and r2["ok"], "«Получить сертификат сейчас» при живом — удачно", ""); note(f"новый выпущен: {s1 != s0}, во второй раз: {s2 != s1}")
    n = sh("docker", "exec", "awg-router", "sh", "-c", "ls -la /data/acme/certificates /data/acme/accounts; stat -c '%a %n' /data /data/*").stdout
    note(n[-1900:])
    s = restart_time("перезапуск с живым сертификатом"); res(s is not None and s < 30, "перезапуск с живым сертификатом быстрый", s)


def s_domain():
    title("домен")
    a = A(); r = a("PUT", "tls", {"domain": "panel.ya10.test", "source": "letsencrypt"}); note({k: r.get(k) for k in ("ok", "confirm", "warn", "url")}); settled(a); note(line(a))
    c = cert(a.port); res("Pebble" in c[0] and "panel.ya10.test" in c[1], "сертификат на домен", c)
    r = a("PUT", "tls", {"domain": "nope.ya10.test", "source": "letsencrypt"}); res(bool(r.get("confirm")), "домен не находится — вопрос, а не сохранение", r.get("confirm"))
    a("PUT", "tls", {"domain": IP, "source": "letsencrypt"}); settled(a); note(line(a)); res(IP in cert(a.port)[1], "обратно на IP", "")


def s_renew():
    title("продление: сертификат на 15 минут")
    a = A(); pebble(900); shutil.rmtree(f"{DIR}/data/acme", ignore_errors=True); up(); wait_port(a.port); a = A(); settled(a); c = cert(a.port); note(c)
    time.sleep(500); t = time.time(); r = a("POST", "tls/renew", {}); c2 = cert(a.port); note(f"через 500 с «Получить сейчас»: {r['ok']}, {time.time() - t:.0f} с; было осталось {c[2]}, стало {c2[2]}")
    res("Pebble" in c2[0] and c2[2] > 600 and c2[2] > c[2] - 400, "lego продлил сам, когда пора", c2[2]); pebble(); shutil.rmtree(f"{DIR}/data/acme", ignore_errors=True); up(); wait_port(a.port)


def s_cf():
    title("домен через DNS Cloudflare")
    sh("docker", "exec", "-i", "awg-router", "sh", "-c", "cat >>/etc/ssl/certs/ca-certificates.crt; python3 -c \"import ssl;print(ssl.get_default_verify_paths())\"; echo 'nameserver 127.0.0.1' >/etc/resolv.conf; cat /etc/hosts | grep -c cloudflare", input=open(f"{W}/ca.pem").read())
    a = A(); b = {"domain": "panel.ya10.test", "source": "letsencrypt", "challenge": "cloudflare"}
    for n, t in (("чужой токен", "bad" * 14), ("не похоже", "abc")):
        try: r = a("PUT", "tls", {**b, "cf_token": t})
        except RuntimeError as e: r = str(e)[-220:]
        note((n, r if isinstance(r, str) else {k: r.get(k) for k in ("ok", "confirm")}))
    r = a("PUT", "tls", {**b, "cf_token": "T" * 40}); settled(a); note(line(a)); c = cert(a.port)
    res("Pebble" in c[0] and "panel.ya10.test" in c[1] and c[2] > 80 * 86400, "настоящий lego получил сертификат через DNS Cloudflare, 90 дней", c); note(open(f"{W}/cf.log").read()[-900:])
    st = json.dumps(a("GET", "state")); res("T" * 40 not in st, "токена нет в ответах панели"); res(not [x for x in logs() if "T" * 40 in x], "токена нет в журнале")
    res(oct(os.stat(f"{DIR}/data/tls.json").st_mode)[-3:] == "600", "tls.json — только root")
    a("PUT", "tls", {"domain": IP, "source": "letsencrypt"}); settled(a); res("T" * 40 not in open(f"{DIR}/data/tls.json").read(), "вернулись к порту 80 — токен с сервера убран"); up(); wait_port(a.port)


def s_deny():
    title("Let's Encrypt недоступен: сколько закрыта панель")
    a = A(); P = a.port
    for how, rule in (("молчит (пакеты пропадают)", ["-p", "tcp", "-o", "lo", "--dport", "14000", "-j", "DROP"]), ("отказывает сразу", ["-p", "tcp", "-o", "lo", "--dport", "14000", "-j", "REJECT", "--reject-with", "tcp-reset"]),
                      ("отвечает, а порт 80 снаружи закрыт", ["-p", "tcp", "-o", "lo", "--dport", "80", "-j", "DROP"])):
        fresh(); sh("iptables", "-I", "OUTPUT", *rule)
        try: s = restart_time(f"сертификата нет, Let's Encrypt {how}")
        finally: sh("iptables", "-D", "OUTPUT", *rule)
        a = A(); note(line(a)); note(logs("6m", "tls|TLS|lego")[-3:])
    title("остановка, пока получает сертификат")
    a("PUT", "settings", {"on_stop": "restore"}); time.sleep(12)
    nft = lambda: sh("docker", "exec", "awg-router-net", "nft", "list", "tables", check=False).stdout.split("\n") if MODE == "container" else sh("nft", "list", "tables").stdout.split("\n")
    note(f"правила панели до: {[x for x in nft() if 'awgr' in x]}")
    t = time.time(); sh("docker", "stop", "awg-router"); note(f"обычная остановка: {time.time() - t:.1f} с, код {sh('docker', 'inspect', '-f', '{{.State.ExitCode}}', 'awg-router').stdout.strip()}, правила после: {[x for x in nft() if 'awgr' in x]}")
    fresh(); r = ["-p", "tcp", "-o", "lo", "--dport", "14000", "-j", "DROP"]; sh("iptables", "-I", "OUTPUT", *r); sh("docker", "start", "awg-router"); time.sleep(25)
    note(f"панель получает сертификат; порт открыт: {wait_port(P, 1) is not None}; правила: {[x for x in nft() if 'awgr' in x]}")
    t = time.time(); sh("docker", "stop", "awg-router"); left = [x for x in nft() if "awgr" in x]; code = sh('docker', 'inspect', '-f', '{{.State.ExitCode}}', 'awg-router').stdout.strip()
    note(f"остановка в это время: {time.time() - t:.1f} с, код {code}, правила после: {left}"); sh("iptables", "-D", "OUTPUT", *r)
    sh("docker", "start", "awg-router"); wait_port(P); a = A(); a("PUT", "settings", {"on_stop": "keep"}); settled(a)


def s_two():
    title("второй адрес — IPv6: два запуска lego подряд")
    dev = re.search(r"dev (\S+)", sh("ip", "route", "get", "1.1.1.1").stdout)[1]; v6 = "2001:db8:10::7"; sh("sysctl", "-qw", f"net.ipv6.conf.{dev}.disable_ipv6=0", check=False); sh("ip", "-6", "addr", "add", v6 + "/64", "dev", dev, "nodad", check=False)
    a = A(); a("PUT", "server", {"extra_hosts": [v6], "confirm": True}); a("PUT", "server", {"client_host": v6, "confirm": True}); time.sleep(3); fresh(); r = a("POST", "tls/renew", {}); c = cert(a.port); res(r["ok"] and v6 in [str(__import__("ipaddress").ip_address(x)) for x in c[1] if ":" in x or "." in x and x[0].isdigit()], "сертификат на оба адреса", c); note(line(a))
    fresh(); rule = ["-p", "tcp", "-o", "lo", "--dport", "14000", "-j", "DROP"]; sh("iptables", "-I", "OUTPUT", *rule)
    try: s = restart_time("два адреса, сертификата нет, Let's Encrypt молчит"); res(s is not None and s < 300, "панель открылась раньше, чем установщик откатывает обновление (300 с)", s)
    finally: sh("iptables", "-D", "OUTPUT", *rule)
    a = A(); a("PUT", "server", {"client_host": IP, "confirm": True}); a("PUT", "server", {"extra_hosts": [], "confirm": True})


def s_upd():
    title("обновление панели: два адреса, сертификата нет, Let's Encrypt молчит — не откатит ли его установщик")
    dev = re.search(r"dev (\S+)", sh("ip", "route", "get", "1.1.1.1").stdout)[1]; v6 = "2001:db8:10::7"; sh("sysctl", "-qw", f"net.ipv6.conf.{dev}.disable_ipv6=0", check=False); sh("ip", "-6", "addr", "add", v6 + "/64", "dev", dev, "nodad", check=False)
    a = A(); P = a.port; a("PUT", "server", {"extra_hosts": [v6], "confirm": True}); a("PUT", "server", {"client_host": v6, "confirm": True}); time.sleep(3)
    img = lambda: sh("docker", "inspect", "-f", "{{.Image}}", "awg-router", check=False).stdout.strip()[7:19]
    def update(n):
        open(f"{DIR}/app/version.py", "a").write(f"# stand {n}\n"); i0 = img(); t = time.time()
        r = sh("bash", "-c", f"AWGR_INSTALL={MODE} AWGR_ACCESS=public AWGR_ENGINE=go bash {DIR}/install.sh </dev/null >/root/upd{n}.log 2>&1; echo rc=$?", check=False, timeout=1500).stdout.strip()
        o = [mask(x) for x in open(f"/root/upd{n}.log").read().splitlines() if re.search("did not start|previous one|Waiting for|temporary|certificate|Panel is|is ready|rror", x)]
        note(f"{r}, {time.time() - t:.0f} с; образ был {i0}, стал {img()}"); note([x[:200] for x in o][-8:]); return r, i0 != img()
    note("права /opt: " + sh("bash", "-c", "stat -c '%a' /opt; getfacl -c /opt 2>/dev/null | tr '\\n' ' '; umask", check=False).stdout)
    r, new = update(1); res("rc=0" in r and new, "контроль: Let's Encrypt отвечает — обновилась")
    fresh(); rules = [["-p", "tcp", "-o", "lo", "--dport", d, "-j", "DROP"] for d in ("14000", "443")]; [sh("iptables", "-I", "OUTPUT", *q) for q in rules]
    try: r, new = update(2); res("rc=0" in r and new, "Let's Encrypt молчит — обновилась", r)
    finally: [sh("iptables", "-D", "OUTPUT", *q) for q in rules]
    note(sh("docker", "ps", "-a", "--format", "{{.Names}} {{.Status}}").stdout)


def nginx_host():
    sh("bash", "-c", "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx >/dev/null 2>&1; systemctl enable --now nginx; systemctl is-active nginx")


def web(a, act):
    try: r = a("POST", "tls/web", {"action": act}); settled(a); return "ok"
    except RuntimeError as e: return str(e)[-330:]


def s_nginx():
    title("nginx на хосте держит порт 80")
    a = A(); nginx_host(); d = a("GET", "tls/web"); note({k: d.get(k) for k in ("kind", "process", "where", "auto", "reason", "file")}); res(d["kind"] == "nginx" and d["auto"], "панель узнала nginx и может сама", "")
    fresh(); restart_time("nginx стоит, проверка не настроена, сертификата нет"); a = A(); note(line(a)); res(bool(tls(a)["port80"]), "панель говорит, что порт 80 занят")
    r = web(a, "add"); note(r); c = cert(a.port); note(line(a)); res(r == "ok" and "Pebble" in c[0], "добавила файл в nginx и получила сертификат", c)
    res(os.path.exists(tls(a)["web"]["file"]) and sh("nginx", "-t", check=False).returncode == 0, "файл на месте, nginx здоров")
    t = [threading.Thread(target=web, args=(A(), "add")) for _ in range(2)]; [x.start() for x in t]; [x.join() for x in t]; res(sh("nginx", "-t", check=False).returncode == 0 and tls(a)["web"], "два нажатия «Добавить» разом", tls(a)["web"] and tls(a)["web"]["file"])
    title("nginx убрали, проверка через него осталась (Г12)")
    sh("systemctl", "disable", "--now", "nginx"); note(f"порт 80 слушают: {sh('ss', '-Hltn', 'sport = :80').stdout.strip() or 'никто'}")
    fresh(); r = a("POST", "tls/renew", {}); note(f"продление: ok={r['ok']}; {line(a)}")
    restart_time("после перезапуска"); a = A(); note(line(a)); res(tls(a)["active"] == "letsencrypt", "порт 80 свободен — сертификат выдаётся", ""); note(f"tls/web говорит: { {k: a('GET', 'tls/web').get(k) for k in ('kind', 'web')} }")
    note("«Убрать из веб-сервера»: " + web(a, "remove")); fresh(); r = a("POST", "tls/renew", {}); res(r["ok"], "…после «Убрать из веб-сервера» — выдаётся", line(a))


def s_ngbad():
    title("nginx со сломанным конфигом и папка только для чтения (Г14)")
    a = A(); nginx_host()
    open("/etc/nginx/conf.d/broken.conf", "w").write("server { listen 80; this_is_wrong on; }\n"); note("сломанный чужой файл: " + web(a, "add")); res(not os.path.exists("/etc/nginx/conf.d/awg-router-acme.conf"), "своего файла не осталось"); os.remove("/etc/nginx/conf.d/broken.conf")
    open("/etc/nginx/conf.d/same.conf", "w").write(f"server {{ listen 80; server_name {IP}; location / {{ return 200 'mine'; }} }}\n"); sh("systemctl", "reload", "nginx"); note("у сервера уже есть сайт на этот же адрес: " + web(a, "add")); res(not os.path.exists("/etc/nginx/conf.d/awg-router-acme.conf"), "своего файла не осталось"); os.remove("/etc/nginx/conf.d/same.conf"); sh("systemctl", "reload", "nginx")
    note("обычное добавление: " + web(a, "add")); f0 = tls(a)["web"]
    sh("chattr", "+i", "/etc/nginx/conf.d"); note("папку закрыли от записи, «Добавить» ещё раз: " + web(a, "add")); note(f"запомнено: {tls(a)['web'] and tls(a)['web']['file']}; файл есть: {os.path.exists('/etc/nginx/conf.d/awg-router-acme.conf')}")
    try: r = a("PUT", "tls", {"domain": "web.ya10.test", "source": "letsencrypt"}); r = {k: r.get(k) for k in ("ok", "warn", "url")}
    except RuntimeError as e: r = str(e)[-260:]
    settled(a); note(f"смена адреса панели при этом: {r}; tls.json: домен {json.load(open(DIR + '/data/tls.json')).get('domain')!r}; {line(a)}")
    sh("chattr", "-i", "/etc/nginx/conf.d")
    try: a("PUT", "tls", {"domain": IP, "source": "letsencrypt"})
    except RuntimeError as e: note(str(e)[-200:])
    settled(a); web(a, "remove"); sh("systemctl", "disable", "--now", "nginx")


def s_ngdock():
    title("nginx в Docker")
    a = A(); os.makedirs(f"{W}/nx/conf.d", exist_ok=True); open(f"{W}/nx/conf.d/default.conf", "w").write("server { listen 80 default_server; location / { return 200 'site'; } }\n")
    sh("docker", "run", "-d", "--name", "web1", "-p", "80:80", "-v", f"{W}/nx/conf.d:/etc/nginx/conf.d", "nginx:alpine"); time.sleep(3)
    d = a("GET", "tls/web"); note({k: d.get(k) for k in ("kind", "where", "container", "auto", "reason", "file")}); r = web(a, "add"); fresh(); a("POST", "tls/renew", {}); c = cert(a.port); res(r == "ok" and "Pebble" in c[0] and d["where"] == "docker", "nginx в контейнере, папка с хоста: добавила и получила", (r, c[0])); note(line(a))
    sh("docker", "rm", "-f", "web1"); sh("docker", "run", "-d", "--name", "web1", "-p", "80:80", "-v", f"{W}/nx/conf.d:/etc/nginx/conf.d", "nginx:alpine"); time.sleep(2); fresh(); r = a("POST", "tls/renew", {}); res(r["ok"], "контейнер nginx пересоздали — проверка живёт", "")
    web(a, "remove"); sh("docker", "rm", "-f", "web1"); sh("docker", "run", "-d", "--name", "web1", "-p", "80:80", "-v", f"{W}/nx/conf.d:/etc/nginx/conf.d:ro", "nginx:alpine"); time.sleep(2); d = a("GET", "tls/web"); note(("папка только для чтения", d["auto"], d["reason"]))
    sh("docker", "rm", "-f", "web1"); sh("docker", "run", "-d", "--name", "web1", "-p", "80:80", "nginx:alpine"); time.sleep(2); d = a("GET", "tls/web"); note(("конфиг внутри образа", d["auto"], d["reason"])); sh("docker", "rm", "-f", "web1")
    sh("docker", "run", "-d", "--name", "web1", "-p", "80:80", "caddy:alpine"); time.sleep(2); d = a("GET", "tls/web"); note(("Caddy в Docker", d["kind"], d["auto"], d["reason"], d.get("snippet", "")[-160:])); sh("docker", "rm", "-f", "web1")


def s_noproxy():
    title("порт 80 у контейнера, а docker-proxy нет (Г13)")
    a = A(); p = "/etc/docker/daemon.json"; old = open(p).read() if os.path.exists(p) else None
    json.dump({**(json.loads(old) if old else {}), "userland-proxy": False}, open(p, "w")); sh("systemctl", "restart", "docker"); time.sleep(15); sh("docker", "start", "pebble", "awg-router", check=False); wait_port(14000, 60); wait_port(a.port); shutil.rmtree(f"{DIR}/data/acme", ignore_errors=True)
    sh("docker", "run", "-d", "--name", "web1", "-p", "80:80", "nginx:alpine"); time.sleep(3); note(f"ss: {sh('ss', '-Hltnp', 'sport = :80').stdout.strip()[:160] or 'порт 80 никто не слушает'}"); a = A()
    d = a("GET", "tls/web"); note({k: d.get(k) for k in ("kind", "auto", "process")}); fresh(); t = time.time(); r = a("POST", "tls/renew", {}); note(f"продление: ok={r['ok']} за {time.time() - t:.0f} с; {line(a)}")
    sh("docker", "rm", "-f", "web1"); open(p, "w").write(old) if old else os.remove(p); sh("systemctl", "restart", "docker"); time.sleep(15); sh("docker", "start", "pebble", "awg-router", check=False); wait_port(14000, 60); wait_port(a.port)


def s_apache():
    title("Apache на хосте")
    a = A(); sh("bash", "-c", "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq apache2 >/dev/null 2>&1; systemctl enable --now apache2; systemctl restart apache2"); time.sleep(2)
    d = a("GET", "tls/web"); note({k: d.get(k) for k in ("kind", "process", "auto", "reason", "file")}); r = web(a, "add"); fresh(); a("POST", "tls/renew", {}); c = cert(a.port); res(r == "ok" and "Pebble" in c[0], "Apache: добавила и получила", (r, c[0])); note(line(a))
    note("убрать: " + web(a, "remove")); res(not glob.glob("/etc/apache2/sites-*/awg-router-acme.conf") and not os.path.exists("/var/lib/awg-router"), "за собой убрано всё", glob.glob("/etc/apache2/sites-*/awg*")); ap_ok("после «Убрать из веб-сервера»"); sh("bash", "-c", "rm -f /etc/apache2/sites-enabled/awg-router-acme.conf"); sh("systemctl", "disable", "--now", "apache2", check=False)


def ap_ok(what):
    """Жив ли Apache человека: проверка конфига, перезапуск (как после перезагрузки сервера), открывается ли его сайт."""
    p = sh("apache2ctl", "configtest", check=False); note(f"{what}: ссылки {sh('ls', '-l', '/etc/apache2/sites-enabled/').stdout.splitlines()[1:]}"); note("configtest: " + (p.stderr + p.stdout).strip()[-300:])
    r = sh("systemctl", "restart", "apache2", check=False); time.sleep(2); c = sh("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", "Host: site.test", "http://127.0.0.1/", check=False).stdout
    res(p.returncode == 0 and r.returncode == 0 and c == "200", f"Apache человека после этого запускается и отдаёт сайт — {what}", f"configtest rc={p.returncode}, restart rc={r.returncode}, сайт {c}")


def s_apbad():
    title("Apache: добавить не вышло — всё ли как было")
    a = A(); sh("bash", "-c", "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq apache2 >/dev/null 2>&1; systemctl enable --now apache2; systemctl restart apache2"); time.sleep(2); ap_ok("до панели")
    # проверочный файл не отдаётся: свой сайт человека перехватывает всё (a… раньше awg… по алфавиту)
    open("/etc/apache2/sites-enabled/aaa.conf", "w").write(f"<VirtualHost *:80>\n ServerName {IP}\n Redirect 404 /\n</VirtualHost>\n"); sh("systemctl", "reload", "apache2"); note("«Добавить»: " + web(a, "add")); os.remove("/etc/apache2/sites-enabled/aaa.conf"); ap_ok("после неудачного «Добавить»")
    sh("bash", "-c", "rm -f /etc/apache2/sites-enabled/awg-router-acme.conf; systemctl restart apache2"); r = web(a, "add"); note(f"«Добавить» обычное: {r}"); ap_ok("файл панели стоит")


def s_unin():
    title("удаление панели: что осталось в чужом веб-сервере")
    note(tls(A())["web"]); p = subprocess.run("printf 'yes\\n1\\n1\\n' | timeout 600 script -qec 'awg-router uninstall' /dev/null >/root/un.log 2>&1; echo rc=$?; tail -c 700 /root/un.log | tr -d '\\r'", shell=True, capture_output=True, text=True); note(p.stdout[-900:])
    note(f"панель: {os.path.exists(DIR)}; /var/lib/awg-router: {os.path.exists('/var/lib/awg-router')}"); ap_ok("после «awg-router uninstall»")


def s_own():
    title("свой сертификат с диска хоста, как у certbot")
    a = A(); L = "/etc/letsencrypt/live/panel.ya10.test"; AR = "/etc/letsencrypt/archive/panel.ya10.test"; os.makedirs(L, exist_ok=True); os.makedirs(AR, exist_ok=True)
    def issue(n, days=30):
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{AR}/privkey{n}.pem", "-out", f"{W}/o.csr", "-subj", "/CN=o"); open(f"{W}/e", "w").write("subjectAltName=DNS:panel.ya10.test\n")
        sh("openssl", "x509", "-req", "-in", f"{W}/o.csr", "-CA", f"{W}/ca.pem", "-CAkey", f"{W}/ca.key", "-CAcreateserial", "-days", str(days), "-out", f"{AR}/fullchain{n}.pem", "-extfile", f"{W}/e")
    def link(n, what=("fullchain", "privkey")):
        for w in what:
            if os.path.lexists(f"{L}/{w}.pem"): os.remove(f"{L}/{w}.pem")
            os.symlink(f"../../archive/panel.ya10.test/{w}{n}.pem", f"{L}/{w}.pem")
    issue(1); link(1); b = {"domain": "panel.ya10.test", "source": "custom", "cert": f"{L}/fullchain.pem", "key": f"{L}/privkey.pem"}
    r = a("PUT", "tls", b); settled(a); c = cert(a.port); res("ya10 root" in c[0], "свой сертификат отдаётся", c); restart_time("перезапуск со своим")
    issue(2, 60); link(2, ("fullchain",)); t = time.time(); time.sleep(310); note(f"certbot обновил один файл из двух: {line(a)}"); link(2); c0 = c[2]
    while time.time() - t < 700 and cert(a.port)[2] < c0 + 86400 * 20: time.sleep(5)
    res(cert(a.port)[2] > c0 + 86400 * 20, "новый подхвачен без перезапуска", f"{time.time() - t:.0f} с")
    a("PUT", "tls", {"domain": IP, "source": "letsencrypt"}); settled(a)


def s_src():
    title("с какого адреса выходит сам сервер: lego через свой посредник CONNECT")
    dev = re.search(r"dev (\S+)", sh("ip", "route", "get", "1.1.1.1").stdout)[1]; ip2 = IP.rsplit(".", 1)[0] + "." + str((int(IP.rsplit(".", 1)[1]) + 77) % 200 + 20); sh("ip", "addr", "add", ip2 + "/32", "dev", dev); HIDE.append(ip2); sh("iptables", "-t", "nat", "-I", "POSTROUTING", "-s", ip2, "-o", dev, "-j", "SNAT", "--to-source", IP)
    a = A()
    try: a("PUT", "server", {"out_hosts": [ip2], "confirm": True}); time.sleep(60); a("PUT", "settings", {"own_src": ip2}); note(f"настройки приняты; адреса: {json.dumps(a('GET', 'state').get('addrs'), ensure_ascii=False)[:500]}")
    except RuntimeError as e: note(str(e)[-300:]); return
    time.sleep(3); shutil.rmtree(f"{DIR}/data/acme", ignore_errors=True); cap = subprocess.Popen(["timeout", "60", "tcpdump", "-lni", "lo", "tcp dst port 14000 and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True); time.sleep(1.5)
    r = a("POST", "tls/renew", {}); cap.terminate(); o = cap.stdout.read(); by = {k: len(re.findall(re.escape(v) + r"\.\d+ >", o)) for k, v in (("выбранный", ip2), ("127.0.0.1", "127.0.0.1"), ("основной", IP))}
    note(("через панель (адрес должен быть «работает»):", r["ok"], by)); note(line(a))
    code = """import os, subprocess, sys
from app import srcnet, config
with srcnet.ConnectProxy(sys.argv[1]) as px:
    p = subprocess.run(["lego", "run", "--accept-tos", "--path", "/tmp/ya10-acme", "--server", config.ACME_SERVER, "--key-type", "ec256", "--http", "--no-random-sleep", "--http.address", ":80", "--profile", "shortlived", "-d", sys.argv[2]], capture_output=True, text=True, timeout=200, env={**os.environ, "HTTPS_PROXY": px.url, "https_proxy": px.url, "NO_PROXY": ""})
print("rc", p.returncode, (p.stderr or p.stdout)[-200:] if p.returncode else os.listdir("/tmp/ya10-acme/certificates"))
"""
    cap = subprocess.Popen(["timeout", "60", "tcpdump", "-lni", "lo", "tcp dst port 14000 and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True); time.sleep(1.5)
    q = sh("docker", "exec", "awg-router", "python3", "-c", code, ip2, IP, check=False)
    time.sleep(1); cap.terminate(); o = cap.stdout.read(); by = {k: len(re.findall(re.escape(v) + r"\.\d+ >", o)) for k, v in (("выбранный", ip2), ("127.0.0.1", "127.0.0.1"), ("основной", IP))}
    res("rc 0" in q.stdout and by["выбранный"] > 0 and not by["основной"] and not by["127.0.0.1"], "настоящий lego через посредник CONNECT панели — с выбранного адреса", (by, (q.stdout + q.stderr)[-300:])); a("PUT", "settings", {"own_src": ""}); a("PUT", "server", {"out_hosts": [], "confirm": True})


def s_port():
    title("порт панели занят чужой программой")
    a = A(); P = a.port; nft = lambda: [x for x in (sh("docker", "exec", "awg-router-net", "nft", "list", "tables", check=False) if MODE == "container" else sh("nft", "list", "tables")).stdout.split("\n") if "awgr" in x]
    n0 = nft(); sh("docker", "stop", "awg-router"); thief = subprocess.Popen([sys.executable, "-m", "http.server", str(P)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(1); sh("docker", "start", "awg-router"); time.sleep(75)
    i = sh("docker", "inspect", "-f", "{{.RestartCount}} {{.State.Status}} {{.State.ExitCode}}", "awg-router").stdout.strip(); note(f"75 с: перезапусков, состояние, код — {i}; правила до {n0}, теперь {nft()}; что в журнале: {[x[-200:] for x in logs('2m', 'in use|Errno|Traceback')][-3:]}")
    note("awg-router info: " + sh("bash", "-c", "timeout 40 awg-router info 2>&1 | tail -6", check=False).stdout[-600:])
    thief.kill(); s = wait_port(P, 120); note(f"порт освободили — панель открылась через {s} с"); res(s is not None and nft() == n0, "порт освободили — панель поднялась сама, правила те же", (n0, nft()))
    title("адрес сервера не задан, наружу по HTTPS закрыто: сколько ждёт порт")
    set_env(PUBLIC_HOST=""); st = json.load(open(f"{DIR}/data/state.json")); note({k: st["settings"].get(k) for k in ("public_host", "client_host")}); r = ["-p", "tcp", "--dport", "443", "-m", "owner", "--uid-owner", "0", "-j", "DROP"]; fresh(); sh("iptables", "-I", "OUTPUT", *r)
    try: t = time.time(); up(); s = wait_port(P, 200); note(f"порт открылся через {s} с (вместе с docker compose up — {time.time() - t:.0f} с)"); a = A(); note(line(a)); note({k: a("GET", "state")["panel"].get(k) for k in ("url", "host", "port")})
    finally: sh("iptables", "-D", "OUTPUT", *r)
    set_env(PUBLIC_HOST=IP); up(); wait_port(P)


ALL = [k[2:] for k in list(globals()) if k.startswith("s_")]
ALL.remove("unin"); ALL.remove("upd"); want = sys.argv[1].split(",") if sys.argv[1:] and sys.argv[1] != "all" else ALL
prep()
for n in want:
    try: globals()["s_" + n]()
    except Exception as e:  # noqa: BLE001
        res(False, f"сценарий {n} оборвался", repr(e)[:500])
        for r in (["-p", "tcp", "-o", "lo", "--dport", "14000", "-j", "DROP"], ["-p", "tcp", "-o", "lo", "--dport", "80", "-j", "DROP"]):
            sh("iptables", "-D", "OUTPUT", *r, check=False)
        sh("docker", "start", "awg-router", check=False); wait_port(int(env()["PANEL_PORT"]))
finish()

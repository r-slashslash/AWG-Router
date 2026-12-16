#!/usr/bin/env python3
"""ВРЕМЕННЫЙ стенд проверки Ч, часть 3б: уход панели (откат на 1.26.0, удаление «оставить» и «убрать всё», переход режима) с включённым
SOCKS5: пользователь входит раз в 20 мс, стадия протокола каждой попытки; что осталось на хосте; второй контейнер AmneziaWG, который панель
не ведёт (app=run|stopped|busy), и его настоящий клиент. LEAVE=<что> APP=<вид второго контейнера|->. Удалить с веткой audit-tmp-ch3b-net."""
import os, re, subprocess, sys, time
H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, H)
import g3b  # noqa: E402
from g3b import LOGS, MODE, S1, S2, SDIR, add, check, cl, events, now, port, res, rows, run, sh, tally  # noqa: E402
DIR = "/opt/awg-router"
REL = "https://github.com/r-slashslash/AWG-Router/releases/download/v1.26.0/awg-router.tar.gz"


def snap():
    c = """echo "--INPUT"; iptables -S INPUT | grep -E 'awgr|awgs0'; ip6tables -S INPUT | grep -E 'awgr|awgs0'
echo "--FORWARD"; iptables -S FORWARD | grep awgs0; echo "--NAT"; iptables -t nat -S POSTROUTING | grep -F "$(sed -n 's/^Address *= *//p' /root/c5/logs/socks.conf.was | cut -d. -f1-3)."
echo "--NFT"; nft list tables | grep awgr; echo "--LINK"; ip -o link | grep -oE 'awg[a-z0-9]+|awl[a-z0-9]+' | sort -u | tr '\\n' ' '
echo "--DOCKER"; docker ps -a --format '{{.Names}}={{.State}}' | tr '\\n' ' '; echo; echo "--PORT"; ss -Hlntup "sport = :$(cat /root/c5/logs/port3b)"
echo "--FILES"; ls -la /opt/awg-router/awg-server/socks /opt/awg-router/awg-server/socks/run 2>/dev/null | awk '{print $1,$3,$4,$9}' | grep -v total"""
    return run(c).stdout


def app_up(kind):
    """Контейнер AmneziaWG не панелью — образ сервера 1.26.0, свой start.sh с NAT (как стенд установщика этапа 2.5) — и его клиент."""
    run(f"cd {LOGS} && curl -fsSL -o rel.tgz {REL}", 120)
    ref = lambda k: run(f"tar -xzOf {LOGS}/rel.tgz awg-router/IMAGES | sed -n 's/^{k}=//p'").stdout.strip()  # noqa: E731
    srv, pan = ref("SERVER_IMAGE"), ref("PANEL_IMAGE")
    open(LOGS + "/app-start.sh", "w").write("""#!/bin/bash
awg-quick down /opt/amnezia/awg/awg0.conf 2>/dev/null
awg-quick up /opt/amnezia/awg/awg0.conf
iptables -A FORWARD -i awg0 -j ACCEPT
iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.8.9.0/24 -j MASQUERADE
tail -f /dev/null
""")
    r = run(f"""docker pull -q {srv}; docker pull -q {pan}; docker tag {srv} amnezia-awg2; mkdir -p {LOGS}/appconf
docker run --rm --network none -v {LOGS}/appconf:/out {pan} python3 -m app.initserver --out /out --port 4711 --subnet 10.8.9.0/24
priv=$(docker run --rm {pan} awg genkey); pub=$(echo "$priv" | docker run --rm -i {pan} awg pubkey); psk=$(docker run --rm {pan} awg genpsk)
printf '\\n[Peer]\\nPublicKey = %s\\nPresharedKey = %s\\nAllowedIPs = 10.8.9.7/32\\n' "$pub" "$psk" >>{LOGS}/appconf/awg0.conf
spub=$(sed -n 's/^PrivateKey *= *//p' {LOGS}/appconf/awg0.conf | head -1 | docker run --rm -i {pan} awg pubkey)
{{ echo "[Interface]"; echo "PrivateKey = $priv"; sed -n '/^\\[Interface\\]/,/^\\[Peer\\]/p' {LOGS}/appconf/awg0.conf | grep -E '^[A-Za-z0-9]+ *=' | grep -vE '^(PrivateKey|Address|ListenPort|DNS|MTU|Table|Pre|Post|Save)'; echo "[Peer]"; echo "PublicKey = $spub"; echo "PresharedKey = $psk"; echo "AllowedIPs = 0.0.0.0/0"; echo "Endpoint = 10.252.0.1:4711"; echo "PersistentKeepalive = 5"; }} >{LOGS}/appcli.conf
chmod 755 {LOGS}/app-start.sh
docker create --name amnezia-awg2 --restart always --log-driver none --cap-add=NET_ADMIN --cap-add=SYS_MODULE --device /dev/net/tun -p 4711:4711/udp -v /lib/modules:/lib/modules --sysctl net.ipv4.conf.all.src_valid_mark=1 amnezia-awg2
docker cp {LOGS}/appconf/. amnezia-awg2:/opt/amnezia/awg/; docker cp {LOGS}/app-start.sh amnezia-awg2:/opt/amnezia/start.sh; docker start amnezia-awg2; sleep 5
docker cp amnezia-awg2:/usr/bin/awg /usr/local/bin/f-awg; docker cp amnezia-awg2:/usr/bin/amneziawg-go /usr/local/bin/f-awg-go
ip netns add uapp; ip link add ua0 type veth peer name ua1; ip link set ua1 netns uapp; ip addr add 10.252.0.1/30 dev ua0; ip link set ua0 up
ip netns exec uapp sh -c 'ip addr add 10.252.0.2/30 dev ua1; ip link set ua1 up; ip link set lo up'
iptables -t nat -A POSTROUTING -s 10.252.0.0/30 -j MASQUERADE
for c in DOCKER-USER FORWARD; do iptables -I $c -i ua0 -j ACCEPT; iptables -I $c -o ua0 -j ACCEPT; done
ip netns exec uapp /usr/local/bin/f-awg-go uapp0; sleep 1; ip netns exec uapp /usr/local/bin/f-awg setconf uapp0 {LOGS}/appcli.conf
ip netns exec uapp sh -c 'ip addr add 10.8.9.7/32 dev uapp0; ip link set uapp0 up; ip route add {S1}/32 dev uapp0; ip route add {S2}/32 dev uapp0'""", 400)
    time.sleep(6)
    look = app_look()
    res(f"leave app container: {look}")
    if "SITE2 answer" not in look:
        print(re.sub(r"(private key|preshared key|public key|peer): .*", r"\1: …", run(f"""echo "stderr:"; echo {(r.stderr or '')[-900:]!r}
ip netns exec uapp /usr/local/bin/f-awg show uapp0; echo ---; docker exec amnezia-awg2 awg show awg0; docker exec amnezia-awg2 ip -br a; docker exec amnezia-awg2 iptables -t nat -S; docker exec amnezia-awg2 iptables -S
echo ---; ip netns exec uapp ping -c2 -W1 10.252.0.1; docker logs amnezia-awg2 2>&1 | tail -5; docker exec amnezia-awg2 sh -c 'ping -c1 -W1 {S2}; ip route; wget -qO- -T3 http://{S2}:8090/x | head -c 100'
grep -vE 'Key' {LOGS}/appcli.conf | head -20; ss -Hulnp | head; nft list ruleset | grep -nE 'drop|reject' | head -30; conntrack -L -p udp --dport 4711 2>/dev/null | head""").stdout))
    if kind in ("stopped", "busy"):
        run("docker stop -t 2 amnezia-awg2")
    if kind == "busy":
        g3b.bg.append(subprocess.Popen(["python3", "-c", "import socket,time; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('0.0.0.0',4711)); time.sleep(9999)"]))


def app_look():
    st = run("docker inspect -f '{{.State.Status}}/{{.State.StartedAt}}/{{.HostConfig.RestartPolicy.Name}}' amnezia-awg2").stdout.strip()
    get = lambda ip: "answer" if "SITE-ANSWER" in sh(["curl", "-s", "-m", "6", f"http://{ip}:8090/x"], ns="uapp").stdout else "nothing"  # noqa: E731
    tabs = run("nsenter -t $(docker inspect -f '{{.State.Pid}}' amnezia-awg2) -n nft list tables 2>/dev/null | grep awgr | tr '\\n' ','").stdout.strip()
    return f"container {st}; its client: SITE1 {get(S1)}, SITE2 {get(S2)}; the panel's tables in it [{tabs}]"


def main():
    what, app = os.environ["LEAVE"], os.environ.get("APP", "-")
    g3b.setup()
    add("b", "b-gen")
    add("q", "q-block", "block")
    run(f"cp {SDIR}/socks.conf {LOGS}/socks.conf.was")
    if app != "-":
        app_up(app)
    time.sleep(8)
    if what.startswith("off-"):                # SOCKS5 выключен: контейнер остановлен, но есть
        g3b.A.call("PUT", "server", {"socks": {"on": False}})
        time.sleep(4)
        what = what[4:]
    _, B = cl("tries", "b-gen", f"{S2}:8095", 1500, 0.02, "b", bind="192.0.2.44")
    _, Q = cl("tries", "q-block", f"{S2}:8095", 1500, 0.1, "q", bind="192.0.2.43")
    _, LO = cl("long", "b-gen", f"{S2}:8095", 1500, 0, "LEAVE", bind="192.0.2.47")
    time.sleep(8)
    res(f"leave {what} before: {tally(B)}; Docker {run('docker version -f {{.Server.Version}}').stdout.strip()}")
    cmd = {"rollback": f"AWGR_SRC_URL={REL} awg-router update </dev/null",
           "keep": "printf 'yes\\n1\\n1\\n' | script -qec 'awg-router uninstall' /dev/null",
           "all": "printf 'yes\\n2\\n2\\n' | script -qec 'awg-router uninstall' /dev/null",
           "tohost": f"AWGR_MODE=host AWGR_MOVE=yes AWGR_ACCESS=ssh bash {DIR}/install.sh --reconfigure </dev/null",
           "tocont": f"AWGR_MODE=container AWGR_ACCESS=ssh bash {DIR}/install.sh --reconfigure </dev/null"}[what]
    if app in ("stopped", "busy") and what == "rollback":
        # решения Ч, часть 4: прежний установщик запустил бы чужой контейнер — отказ до первого изменения, человек переименует, та же команда
        t = now()
        r = run(cmd, 1500)
        out = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)
        res(f"leave {what} app={app}, the first run: rc {r.returncode}: {[x.strip()[:230] for x in out.splitlines() if 'Nothing was' in x or 'Rename' in x]}")
        time.sleep(20)
        bad = [x for x, s in rows(B, t) if not s.startswith("SITE ")]
        check(f"leave {what} app={app}: refused, nothing changed", r.returncode != 0 and "Rename it first" in out and not bad
              and "1.27" in run(f"cat {DIR}/app/version.py").stdout and app_look().startswith("container exited"), f"bad tries {len(bad)}; {app_look()[:80]}")
        run("docker rename amnezia-awg2 amnezia-awg2-old")
    t = now()
    r = run(cmd, 1500)
    t1 = now()
    open(LOGS + "/leave-cmd.log", "w").write(r.stdout + r.stderr)
    tail = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout)
    for ln in tail.splitlines():
        if re.search(r"SOCKS5|rolled back|Moving the|amnezia-awg2|awg-router-net|\[!\]|^\s*!", ln):
            res(f"leave {what} says: {ln.strip()[:230]}")
    res(f"leave {what}: rc {r.returncode}, {t1 - t:.0f}s")
    time.sleep(40)
    rw = rows(B, t)
    bad = [x for x, s in rw if not s.startswith("SITE ")]
    first = bad[0] if bad else t1
    stages = {}
    for x, s in rw:
        k = s.split()[0]
        a = stages.setdefault(k, [round(x - t, 2), 0, 0])
        a[1], a[2] = round(x - t, 2), a[2] + 1
    res(f"leave {what}: every try since the command — stage [first s, last s, count]: {stages}")
    nowhere = [round(x - t, 2) for x, s in rw if s.startswith(("REP", "CSILENT", "CCLOSED"))]
    check(f"leave {what}: no login was accepted and then led nowhere", not nowhere, f"{len(nowhere)} tries, from +{nowhere[0]} to +{nowhere[-1]}s" if nowhere else "")
    check(f"leave {what}: the blocked user never reached the site", not any(k.startswith("SITE ") for k in tally(Q, t)), str(tally(Q, t)))
    res(f"leave {what}: the long connection {rows(LO, t)[:3]}; first failure +{first - t:.1f}s")
    s = snap()
    print(s)
    if what in ("rollback", "keep", "all"):
        end = tally(B, now() - 10)
        check(f"leave {what}: the port answers nobody", end and all(k.startswith(("NOCONN", "SILENT")) for k in end), str(end))
        left = re.search(r"--INPUT\n(.*?)--NFT", s, re.S)[1]
        left = " | ".join(x for x in left.splitlines() if x and not x.startswith("--"))
        check(f"leave {what}: no rules of the SOCKS5 input are left on the host", not left and "awgr_sport" not in s and "awgs0" not in s, left[:400])
        res(f"leave {what}: tables {re.search(r'--NFT(.*?)--LINK', s, re.S)[1].split()} links {re.search(r'--LINK(.*?)--DOCKER', s, re.S)[1].split()} docker {re.search(r'--DOCKER(.*?)--PORT', s, re.S)[1].strip()}")
        res(f"leave {what}: files {re.search(r'--FILES(.*)', s, re.S)[1].strip().splitlines()}")
        if what == "all":
            check("leave all: the folder with the passwords is gone", not os.path.exists(DIR + "/awg-server/socks") and not os.path.exists(DIR), str(os.path.exists(DIR)))
    else:
        ok = tally(B, now() - 8)
        check(f"leave {what}: after the switch the same login and port work", any(k.startswith("SITE ") for k in ok), str(ok))
    if app in ("stopped", "busy") and what == "rollback":
        run("docker rename amnezia-awg2-old amnezia-awg2")
    if app != "-":
        res(f"leave {what} app={app}: {app_look()}")
        a = app_look()
        if app == "run":
            check(f"leave {what}: a container not led by the panel is untouched", "SITE1 answer" in a and "SITE2 answer" in a and "in it []" in a, a)
        else:
            check(f"leave {what}: a stopped container not led by the panel stays stopped", a.startswith("container exited"), a)
        check(f"leave {what} app={app}: the rollback went through", r.returncode == 0 and "1.26" in run(f"cat {DIR}/app/version.py").stdout, f"rc {r.returncode} {run(f'grep -h VERSION {DIR}/app/version.py').stdout.strip()[:80]}")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        check("leave: the scenario reached its end", False, repr(e)[:300])
    finally:
        for p in g3b.bg:
            if p.poll() is None:
                p.kill()

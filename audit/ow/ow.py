"""ВРЕМЕННЫЙ стенд этапа 3.2, часть 4: сервер панели сам звонит роутеру OpenWrt с пакетом AmneziaWG (сторона B). Панель поставлена
установщиком (audit/s32f/st.sh), роутер — настоящая прошивка в QEMU (vm.sh): WAN 203.0.113.2, сервер панели для него — 198.18.0.1, за
роутером — компьютер (netns owpc, 192.168.1.50).  python3 ow.py <версия OpenWrt>.  Итог — строки «RESULT …»."""
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "s32f"))
import dv  # noqa: E402
from dv import api, note, nx, q, res, say, sh, state  # noqa: E402

VER = sys.argv[1]
dv.LABEL = f"OpenWrt {VER}, {dv.MODE}"
WAN, SRV = "203.0.113.2", "198.18.0.1"
PORT = {"awg": 51830, "wg": 51831}
IF = {"awg": "awg0", "wg": "wgp"}
PROTO = {"awg": "amneziawg", "wg": "wireguard"}
SSH = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=4",
       "-o", "PreferredAuthentications=none,password", "-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=0", "root@192.168.1.1"]


def ow(cmd, check=True, timeout=120, inp=None):
    r = subprocess.run([*SSH, cmd], capture_output=True, text=True, timeout=timeout, input=inp, stdin=None if inp is not None else subprocess.DEVNULL)
    if check and r.returncode:
        raise RuntimeError(f"router: {cmd[:120]}: rc={r.returncode} {(r.stderr or r.stdout)[-500:]}")
    return r.stdout


def boot(secs=180):
    t0 = time.time()
    while time.time() - t0 < secs:
        try:
            if "up" in ow("echo up; uptime", check=False, timeout=10):
                return round(time.time() - t0, 1)
        except subprocess.TimeoutExpired:
            pass
        time.sleep(1)
    print(open("/root/ow/serial.log", errors="replace").read()[-3000:])
    raise SystemExit("the router does not answer")


def hs(p):
    """Рукопожатие у роутера: секунд назад (None — не было)."""
    tool = "awg" if p == "awg" else "wg"
    out = ow(f"{tool} show {IF[p]} latest-handshakes 2>/dev/null; date +%s", check=False).split()
    return int(out[-1]) - int(out[1]) if len(out) >= 3 and out[1] != "0" else None


def live(key):
    """Что видит панель: рукопожатие клиента."""
    c = next(c for c in state()["clients"] if c["public_key"] == key)
    return (c.get("live") or {}).get("handshake")


def till(cond, secs):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return round(time.time() - t0, 1)
        time.sleep(1)
    return None


def pc(secs=4):
    """Сайт с компьютера за роутером: какой адрес он увидел."""
    r = nx("owpc", "curl", "-s", "-m", str(secs), f"http://{dv.SITE}/ow|t|1", check=False)
    return r.stdout.strip() or "none"


def name(a):
    return {WAN: "past the tunnel", "198.51.101.11": "E1", "198.51.100.1": "D"}.get(a, a)


def fw(p):
    ow(f"uci set firewall.dial_{p}=rule; uci set firewall.dial_{p}.name='Allow-{p}'; uci set firewall.dial_{p}.src=wan; uci set firewall.dial_{p}.proto=udp; "
       f"uci set firewall.dial_{p}.dest_port={PORT[p]}; uci set firewall.dial_{p}.target=ACCEPT; uci commit firewall; /etc/init.d/firewall restart 2>/dev/null; true")


def prepare():
    say("booted in", boot())
    print(ow(". /etc/openwrt_release; echo $DISTRIB_DESCRIPTION; uname -r; ip -o addr"))
    ow(f"uci set network.wan.proto=static; uci set network.wan.ipaddr={WAN}; uci set network.wan.netmask=255.255.255.0; uci set network.wan.gateway=203.0.113.1; "
       "uci -q delete network.wan.dns; uci add_list network.wan.dns=1.1.1.1; uci add_list network.wan.dns=8.8.8.8; uci -q delete network.wan6; uci commit network; "
       "(sleep 1; /etc/init.d/network restart) >/dev/null 2>&1 &")
    time.sleep(8)
    boot()
    ok = till(lambda: "200" in ow("wget -q -O /dev/null https://downloads.openwrt.org/ && echo 200", check=False), 60)
    say("the router is on the internet:", ok)
    print(ow("ntpd -q -n -p 0.openwrt.pool.ntp.org 2>&1 | tail -1; date", check=False))
    # пакеты — так, как их ставит человек: скриптом, который называет документация Amnezia
    print(ow("wget -q -O /tmp/i.sh https://raw.githubusercontent.com/Slava-Shchipunov/awg-openwrt/refs/heads/master/amneziawg-install.sh && sh /tmp/i.sh -n -e 2>&1 | tail -25", timeout=400))
    if "awg" not in ow("command -v awg", check=False):
        r = sh("curl", "-s", f"https://api.github.com/repos/Slava-Shchipunov/awg-openwrt/releases/tags/v{VER}", check=False).stdout
        print("packages of the release:", [x for x in re.findall(r'"name": *"([^"]+)"', r) if "x86" in x], r[:200] if "x86" not in r else "")
        print(ow("ubus call system board | grep -E 'target|arch|version'; opkg print-architecture", check=False))
        # пакеты есть, а wget этой прошивки их с GitHub не взял — положить их файлами, как советует сам скрипт
        for n in ("kmod-amneziawg", "amneziawg-tools", "luci-proto-amneziawg"):
            f = next((x for x in re.findall(r'"name": *"([^"]+)"', r) if x.startswith(n + "_") and x.split(".")[-2].endswith("x86_64_x86_64")), None)
            if not f:
                raise RuntimeError("no AmneziaWG packages for this release")
            data = subprocess.run(["curl", "-fsSL", f"https://github.com/Slava-Shchipunov/awg-openwrt/releases/download/v{VER}/{f}"], capture_output=True, timeout=120, check=True).stdout
            subprocess.run([*SSH, f"cat > /tmp/{f}"], input=data, timeout=60, check=True)
            print(ow(f"wget -O /dev/null https://github.com/Slava-Shchipunov/awg-openwrt/releases/download/v{VER}/{f} 2>&1 | tail -4; opkg install /tmp/{f} 2>&1 | tail -4", check=False, timeout=200))
    print(ow("awg --version; modprobe amneziawg; cat /sys/module/amneziawg/version 2>/dev/null; true"))
    print(ow("(command -v apk >/dev/null && apk add luci-proto-wireguard || opkg install luci-proto-wireguard) 2>&1 | tail -5; wg --version", timeout=300, check=False))
    ow("/etc/init.d/rpcd restart; /etc/init.d/uhttpd restart; (sleep 1; /etc/init.d/network restart) >/dev/null 2>&1 &")
    time.sleep(10)
    boot()
    sh("ip", "netns", "add", "owpc")
    sh("ip", "link", "add", "owpch", "type", "veth", "peer", "name", "eth0", "netns", "owpc")
    sh("ip", "link", "set", "owpch", "master", "owb-lan", "up")
    for c in (["link", "set", "lo", "up"], ["addr", "add", "192.168.1.50/24", "dev", "eth0"], ["link", "set", "eth0", "up"], ["route", "add", "default", "via", "192.168.1.1"]):
        nx("owpc", "ip", *c)
    got = till(lambda: pc() == WAN, 40)
    res(got is not None, "without a tunnel the computer behind the router goes by the router's own address (a leak would be seen)", name(pc()))


def one(p):
    say("=====", p)
    r = api("POST", "users", {"name": f"Router-{p}", "proto": p, "dial": f"{WAN}:{PORT[p]}", "turn_on": [p]})
    key = r["public_key"]
    api("PUT", f"clients/{q(key)}", {"outbound": T_up})
    c = api("GET", f"users/{q(key)}/config")["conf"]
    res("Endpoint" not in c and f"ListenPort = {PORT[p]}" in c, f"{p}: the config the panel gives: no Endpoint, ListenPort is there",
        ", ".join(re.sub(r"\s*=.*", "", x) for x in c.splitlines() if "=" in x))
    path = f"/root/ow/{p}.conf"
    with open(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644), "w") as f:
        f.write(c)
    x = subprocess.run([os.environ["SELPY"], f"{HERE}/luci.py", IF[p], PROTO[p], path, "/root/ow/shots"], capture_output=True, text=True, timeout=300)
    print(x.stdout[-3500:], x.stderr[-1500:])
    res("LUCI ok" in x.stdout, f"{p}: the router's own page takes the config as it is (Load configuration)", (x.stdout.strip().splitlines() or ["?"])[-1])
    show = ow(f"uci show network.{IF[p]}; uci show network | grep {PROTO[p]}_{IF[p]}", check=False)
    print(re.sub(r"(key(?:'?)=)'[^']*'", r"\1'…'", show))
    ow(f"ifup {IF[p]}", check=False)
    up = till(lambda: IF[p] in ow("ip -o link", check=False), 30)
    lp = ow(f"{'awg' if p == 'awg' else 'wg'} show {IF[p]} listen-port", check=False).strip()
    res(up is not None and lp == str(PORT[p]), f"{p}: the interface is up and listens on the port of the config", f"port {lp}")
    # порт у роутера закрыт (как из коробки): сервер не дозванивается, панель это говорит
    time.sleep(40)
    res(hs(p) is None and not live(key), f"{p}: the router's port is closed — the server does not get through", f"router {hs(p)}, panel {live(key)}")
    fw(p)
    got = till(lambda: hs(p) is not None, 60)
    seen = till(lambda: live(key), 30)
    res(got is not None and seen is not None, f"{p}: the port is open (one firewall rule) — the server connects by itself", f"{got}s, the panel shows it {seen}s later")
    # один сайт — в туннель: чей адрес он увидел
    a = ow(f"ip route add {dv.RIP}/32 dev {IF[p]}; for i in 1 2 3 4 5 6; do wget -q -T 5 -O - 'http://{dv.RIP}/ow%7Ct%7C1' && break; sleep 2; done; ip route del {dv.RIP}/32 dev {IF[p]}", check=False)
    res(name(a.strip()) == "E1", f"{p}: the router goes to a site through the tunnel — by the client's exit", name(a.strip()))
    return key


def lan():
    """Весь дом — в туннель: «Route Allowed IPs» у пира, свой участок сети, как в инструкции Amnezia для OpenWrt."""
    peer = ow("uci show network | grep '=amneziawg_awg0' | head -1 | cut -d= -f1").strip()
    ow(f"uci set {peer}.route_allowed_ips=1; uci set network.wan.metric=100; uci set network.awg0.metric=20; uci commit network; "
       "uci set firewall.vpn=zone; uci set firewall.vpn.name=vpn; uci set firewall.vpn.network=awg0; uci set firewall.vpn.input=REJECT; uci set firewall.vpn.output=ACCEPT; "
       "uci set firewall.vpn.forward=REJECT; uci set firewall.vpn.masq=1; uci set firewall.vpn.mtu_fix=1; uci set firewall.vpnf=forwarding; uci set firewall.vpnf.src=lan; "
       "uci set firewall.vpnf.dest=vpn; uci commit firewall; (sleep 1; /etc/init.d/network restart; sleep 3; /etc/init.d/firewall restart) >/dev/null 2>&1 &")
    time.sleep(15)
    boot()
    print(ow("ip route; dmesg | tail -5"))
    got = till(lambda: name(pc()) == "E1", 60)
    note(f"all traffic into the tunnel, no route to the server through the provider: {'works' if got is not None else 'does not work'} "
         f"({got}s, the site sees: {name(pc())}, handshake {hs('awg')})")
    print(ow("ip route; awg show awg0 | grep -v key; dmesg | grep -i 'loop\\|awg0' | tail -5", check=False))
    if got is None:
        ow(f"uci set network.tosrv=route; uci set network.tosrv.interface=wan; uci set network.tosrv.target={SRV}/32; uci set network.tosrv.gateway=203.0.113.1; uci commit network; "
           "(sleep 1; /etc/init.d/network restart) >/dev/null 2>&1 &")
        time.sleep(12)
        boot()
        got = till(lambda: name(pc()) == "E1", 90)
        res(got is not None, "with a route to the server through the provider — the computer behind the router goes by the client's exit", f"{got}s, {name(pc())}")
        print(ow("ip route"))
    return got


def steady(secs):
    """Держится ли: компьютер ходит раз в секунду, рукопожатия обновляются (сервер звонит сам каждые 2 минуты)."""
    seen, t0, ages = {}, time.time(), []
    while time.time() - t0 < secs:
        a = name(pc(3))
        seen[a] = seen.get(a, 0) + 1
        if int(time.time() - t0) % 15 == 0:
            ages.append(hs("awg"))
        time.sleep(1)
    res(set(seen) == {"E1"} and max(x or 999 for x in ages) < 150, f"{secs} s of work: only by the client's exit, handshakes renew", f"{seen}, ages {ages}")


def silent(secs):
    """Никто ничего не шлёт: порт роутера и сеанс остаются живыми — первый пакет проходит сразу."""
    time.sleep(secs)
    t0 = time.time()
    a = name(pc(5))
    res(a == "E1", f"after {secs} s of silence the first request goes at once", f"{a}, {round(time.time() - t0, 1)}s, handshake {hs('awg')}s ago")


def again(what, fn, key):
    t0 = time.time()
    fn()
    got = till(lambda: name(pc(2)) == "E1", 240)
    res(got is not None, f"{what}: the server connects again by itself", f"{round(time.time() - t0, 1)}s")


def main():
    global T_up
    dv.lay_net()
    e1 = dv.Exit(1, False).add("block")
    T_up = f"up:{e1.uid}"
    prepare()
    awg, wg = one("awg"), one("wg")
    if lan() is not None:
        steady(260)
        silent(200)
        again("the router's interface restarted", lambda: ow("ifdown awg0; sleep 2; ifup awg0"), awg)
        again("the router rebooted", lambda: (ow("(sleep 1; reboot) >/dev/null 2>&1 &"), time.sleep(10), boot()), awg)
        t0 = time.time()
        api("PUT", f"clients/{q(awg)}", {"outbound": "block"})
        time.sleep(2)
        a = [name(pc(2)) for _ in range(5)]
        res(set(a) == {"none"}, "«Block» for this client: the computer behind the router gets nowhere", a)
        api("PUT", f"clients/{q(awg)}", {"outbound": T_up})
        res(till(lambda: name(pc(2)) == "E1", 30) is not None, "and back to the exit", f"{round(time.time() - t0, 1)}s")
    got = till(lambda: hs("wg") is not None and hs("wg") < 150, 60)
    res(got is not None and bool(live(wg)), "WireGuard on the same router holds on beside it", f"handshake {hs('wg')}s ago")


T_up = ""
try:
    main()
except Exception as e:  # noqa: BLE001
    import traceback
    traceback.print_exc()
    res(False, "the stand itself", str(e)[:300])
finally:
    for pr in dv.procs:
        pr.kill()
    print("\nALL PASS" if not dv.fails else "\nSOME FAIL: " + "; ".join(dv.fails))
sys.exit(1 if dv.fails else 0)

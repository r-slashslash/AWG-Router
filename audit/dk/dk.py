# ВРЕМЕННЫЙ опыт исправлений Я, чат 1г: что отвечает настоящий Docker на подключение к занятому адресу, отключение от bridge, чужую сеть.
import http.client, json, socket, subprocess, sys, time, urllib.parse


class C(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(60)
        self.sock.connect("/var/run/docker.sock")


def api(m, p, body=None):
    c = C("localhost")
    c.request(m, p, json.dumps(body).encode() if body is not None else None, {"Content-Type": "application/json"} if body is not None else {})
    r = c.getresponse()
    b = r.read().decode()
    try:
        b = json.loads(b) if b.strip() else None
    except ValueError:
        pass
    return r.status, b


def sh(*a, check=False):
    p = subprocess.run(a, capture_output=True, text=True)
    if check and p.returncode:
        print("FAILED", a, p.stderr)
    return p


def say(what, x=""):
    print(f"{what}: {x if isinstance(x, str) else json.dumps(x)}", flush=True)


def net(c, n="l"):
    i = api("GET", f"/containers/{c}/json")[1]
    nw = i["NetworkSettings"]["Networks"].get(n)
    st = i["State"]
    return {"state": {k: st[k] for k in ("Running", "Restarting", "Pid", "Status")}, "nets": list(i["NetworkSettings"]["Networks"]),
            n: nw and {"IPAddress": nw["IPAddress"], "IPAMConfig": nw["IPAMConfig"], "EndpointID": bool(nw["EndpointID"]), "NetworkID": bool(nw["NetworkID"])}}


def inns(c, *a):
    pid = api("GET", f"/containers/{c}/json")[1]["State"]["Pid"]
    return sh("nsenter", "-t", str(pid), "-n", "--", *a).stdout.strip() if pid else "(no pid)"


def addrs(c):
    return " | ".join(" ".join(x.split()[1:4:2]) for x in inns(c, "ip", "-o", "-4", "addr").splitlines())


def routes(c):
    return " | ".join(inns(c, "ip", "route").splitlines())


IMG = "alpine:3.22"
for i in range(6):
    if sh("docker", "pull", "-q", IMG).returncode == 0:
        break
    time.sleep(20)
say("docker", sh("docker", "version", "--format", "{{.Server.Version}}").stdout.strip())
BODY = {"Name": "l", "Driver": "macvlan", "Internal": True, "CheckDuplicate": True, "Labels": {"awg-router": "link"},
        "IPAM": {"Driver": "default", "Config": [{"Subnet": "10.255.255.240/28", "Gateway": "10.255.255.241", "AuxiliaryAddresses": {"ready": "10.255.255.254"}}]}}
say("create l", api("POST", "/networks/create", BODY))
say("label of l", sh("docker", "network", "inspect", "-f", '{{index .Labels "awg-router"}}', "l").stdout.encode().decode())
p = sh("docker", "network", "inspect", "-f", '{{index .Labels "awg-router"}}', "nosuch")
say("label of a missing network", [p.returncode, p.stdout, p.stderr])
IP = "10.255.255.243"
con = lambda c, ip=IP: api("POST", "/networks/l/connect", {"Container": c, "EndpointConfig": {"IPAMConfig": {"IPv4Address": ip}}})
dis = lambda c, n="l": api("POST", f"/networks/{n}/disconnect", {"Container": c, "Force": True})
thief = lambda: sh("docker", "run", "-d", "--name", "thief", "--network", "l", "--ip", IP, IMG, "sleep", "9999").returncode
sh("docker", "run", "-d", "--name", "c1", "--restart", "always", IMG, "sleep", "99999", check=True)
say("connect c1", con("c1"))
say("c1 connected", net("c1"))
say("connect again, already there", con("c1"))
print("---- A: the address is taken")
say("disconnect", dis("c1"))
say("c1 disconnected", net("c1"))
say("thief rc", str(thief()))
say("connect, taken", con("c1"))
say("c1 after the refusal", net("c1"))
say("addresses", addrs("c1"))
say("connect once more, taken, recorded", con("c1"))
say("c1", net("c1"))
say("disconnect of the recorded", dis("c1"))
say("c1", net("c1"))
say("connect, taken", con("c1"))
sh("docker", "rm", "-f", "thief")
say("the address is free, connect without a disconnect", con("c1"))
say("c1", net("c1"))
say("addresses", addrs("c1"))
print("---- A2: the same with a disconnect")
dis("c1")
thief()
say("connect, taken", con("c1"))
sh("docker", "rm", "-f", "thief")
say("disconnect", dis("c1"))
say("connect", con("c1"))
say("c1", net("c1"))
say("addresses", addrs("c1"))
print("---- A3: refused, then restarted while taken, and after")
dis("c1")
thief()
con("c1")
say("restart while taken", api("POST", "/containers/c1/restart?t=1"))
say("c1", net("c1"))
time.sleep(5)
say("c1 5 s later", net("c1"))
sh("docker", "rm", "-f", "thief")
time.sleep(12)
say("c1 the address is free for 12 s", net("c1"))
say("start", api("POST", "/containers/c1/start"))
say("c1", net("c1"))
say("addresses", addrs("c1"))
print("---- A4: refused, dockerd restarted")
dis("c1")
thief()
con("c1")
sh("docker", "rm", "-f", "thief")
sh("systemctl", "restart", "docker")
time.sleep(8)
say("c1", net("c1"))
say("addresses", addrs("c1"))
print("---- B: stopped")
api("POST", "/containers/c1/stop?t=1")
say("c1 stopped", net("c1"))
say("connect while stopped and recorded", con("c1"))
api("POST", "/containers/c1/start")
say("c1", net("c1"))
print("---- C: out of the bridge")
for zz in (False, True):
    if zz:
        sh("docker", "network", "create", "zz-out")
        say("connect zz-out", api("POST", "/networks/zz-out/connect", {"Container": "c1"}))
    say("before", [addrs("c1"), routes("c1")])
    say("disconnect bridge", dis("c1", "bridge"))
    say("c1", net("c1", "bridge"))
    say("out of the bridge", [addrs("c1"), routes("c1")])
    say("connect bridge", api("POST", "/networks/bridge/connect", {"Container": "c1"}))
    say("c1", net("c1", "bridge"))
    say("back", [addrs("c1"), routes("c1")])
    say("connect bridge once more", api("POST", "/networks/bridge/connect", {"Container": "c1"}))
say("disconnect bridge, restart", dis("c1", "bridge"))
api("POST", "/containers/c1/restart?t=1")
say("c1 restarted without the bridge", [net("c1", "bridge"), addrs("c1"), routes("c1")])
say("connect bridge", api("POST", "/networks/bridge/connect", {"Container": "c1"}))
api("POST", "/containers/c1/restart?t=1")
say("restarted once more", [net("c1", "bridge"), addrs("c1"), routes("c1")])
print("---- D: falls in a circle")
sh("docker", "run", "-d", "--name", "c2", "--restart", "always", IMG, "false")
con("c2", "10.255.255.244")
for _ in range(6):
    time.sleep(0.7)
    say("c2", net("c2"))
sh("docker", "rm", "-f", "c2")
print("---- E: events")
ev = subprocess.Popen(["docker", "events", "--filter", "type=network", "--format", "{{json .}}"], stdout=subprocess.PIPE, text=True)
time.sleep(1)
dis("c1", "bridge")
api("POST", "/networks/bridge/connect", {"Container": "c1"})
time.sleep(1)
ev.terminate()
print(ev.stdout.read())
print("---- F: a foreign network of the same name")
api("DELETE", "/containers/c1?force=1")
say("rm l", api("DELETE", "/networks/l"))
sh("docker", "network", "create", "l")
say("its label", [sh("docker", "network", "inspect", "-f", '{{index .Labels "awg-router"}}', "l").stdout])
sh("docker", "run", "-d", "--name", "c1", IMG, "sleep", "99999")
say("connect", con("c1"))
say("c1", net("c1"))
say("Labels over the API", api("GET", "/networks/l")[1].get("Labels", "no field"))

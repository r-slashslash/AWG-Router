#!/usr/bin/env python3
"""Замер выходов SOCKS5 (TUN → SOCKS5): hev-socks5-tunnel разных версий против sing-box (tun + socks).

Пространство exk — клиент; exc — «маршрутизатор»: пересылка и программа выхода (её TUN, маршрут к «сайту» 10.99.0.2
через него — как маршрутизатор панели ведёт клиента в выход; трафик пересылаемый, не свой: системный стек sing-box
со своим же адресом клиента не работает); exs — прокси (свой сервер стенда, логин и пароль) и «сайт» на 10.99.0.2.
Программа выхода — на своём ядре (--srv-cpu); итог — строки RESULT.
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from bench import core_busy, mem, proc_cpu  # noqa: E402

DST = "10.99.0.2"
PROXY = "10.252.0.1"


def sh(*c, check=True, ns=None):
    if ns:
        c = ("ip", "netns", "exec", ns) + c
    return subprocess.run(c, check=check, capture_output=True, text=True)


def setup():
    for ns in ("exk", "exc", "exs"):
        sh("ip", "netns", "del", ns, check=False)
        sh("ip", "netns", "add", ns)
        sh("ip", "-n", ns, "link", "set", "lo", "up")
    sh("ip", "link", "add", "exv", "netns", "exc", "type", "veth", "peer", "name", "exw", "netns", "exs")
    sh("ip", "-n", "exc", "addr", "add", "10.252.0.2/30", "dev", "exv")
    sh("ip", "-n", "exs", "addr", "add", f"{PROXY}/30", "dev", "exw")
    sh("ip", "-n", "exc", "link", "set", "exv", "up")
    sh("ip", "-n", "exs", "link", "set", "exw", "up")
    sh("ip", "-n", "exs", "addr", "add", f"{DST}/32", "dev", "lo")
    sh("ip", "link", "add", "exk0", "netns", "exk", "type", "veth", "peer", "name", "exk1", "netns", "exc")
    sh("ip", "-n", "exk", "addr", "add", "10.253.0.2/30", "dev", "exk0")
    sh("ip", "-n", "exc", "addr", "add", "10.253.0.1/30", "dev", "exk1")
    sh("ip", "-n", "exk", "link", "set", "exk0", "up", "mtu", "1500")
    sh("ip", "-n", "exc", "link", "set", "exk1", "up", "mtu", "1500")
    sh("ip", "-n", "exk", "route", "add", "default", "via", "10.253.0.1")
    sh("sysctl", "-qw", "net.ipv4.ip_forward=1", ns="exc")
    sh("sysctl", "-qw", "net.ipv4.conf.all.rp_filter=2", ns="exc")


class Exits:
    def __init__(self, a):
        self.a = a
        self.work = a.work
        os.makedirs(self.work, exist_ok=True)

    def result(self, scn, **kw):
        d = {"prog": self.name, "scn": scn, "host": self.a.host_tag}
        d.update(kw)
        print("RESULT " + json.dumps(d), flush=True)

    def start_side(self):
        """Прокси выхода — свой сервер стенда (hev-socks5-server отказывал UDP ASSOCIATE от sing-box, код 1)."""
        a = self.a
        import hashlib
        salt = "00" * 16
        users = os.path.join(self.work, "proxy-users.json")
        with open(users, "w") as f:
            json.dump({"users": {"exuser": {"salt": salt, "hash": hashlib.sha256(bytes(16) + b"expass").hexdigest(),
                                            "addr": PROXY}}, "plain": {"exuser": "expass"}}, f)
        self.proxy = subprocess.Popen(["ip", "netns", "exec", "exs", "taskset", "-c", a.proxy_cpu, sys.executable,
                                       os.path.join(HERE, "socksin.py"), "--users", users, "--listen",
                                       f"{PROXY}:1080", "--dns", f"{DST}:53"])
        self.sink = subprocess.Popen(["ip", "netns", "exec", "exs", sys.executable, os.path.join(HERE, "sink.py"),
                                      "--addr", DST, "--workers", "2", "--cpus", a.sink_cpus])
        time.sleep(1.5)

    def stop_side(self):
        for p in (self.proxy, self.sink):
            p.terminate()
            p.wait(10)

    def start(self, name):
        a = self.a
        self.name = name
        if name.startswith("hev-"):
            ver = name[4:]
            conf = os.path.join(self.work, f"{name}.yml")
            with open(conf, "w") as f:
                f.write(f"""tunnel:
  name: 'awgr1'
  mtu: 8500
  ipv4: '169.254.200.1'
socks5:
  address: '{PROXY}'
  port: 1080
  udp: 'udp'
  username: 'exuser'
  password: 'expass'
misc:
  log-file: stderr
  log-level: warn
  connect-timeout: 10000
  limit-nofile: 65535
""")
            cmd = [os.path.join(a.hev_dir, ver, "hev-socks5-tunnel"), conf]
            dev = "awgr1"
        else:
            stack = name.split("-", 1)[1]
            conf = os.path.join(self.work, f"{name}.json")
            with open(conf, "w") as f:
                json.dump({
                    "log": {"level": "error"},
                    "inbounds": [{"type": "tun", "tag": "tun", "interface_name": "sbt0",
                                  "address": ["169.254.201.1/30"], "mtu": 8500, "auto_route": False,
                                  "stack": stack}],
                    "outbounds": [{"type": "socks", "tag": "px", "server": PROXY, "server_port": 1080,
                                   "version": "5", "username": "exuser", "password": "expass"}],
                    "route": {"final": "px"},
                }, f)
            cmd = ["sing-box", "run", "-c", conf, "--disable-color"]
            dev = "sbt0"
        log = open(os.path.join(self.work, f"{name}.log"), "ab")
        self.p = subprocess.Popen(["ip", "netns", "exec", "exc", "taskset", "-c", a.srv_cpu] + cmd, stdout=log,
                                  stderr=log)
        end = time.monotonic() + 15
        while time.monotonic() < end:
            if sh("ip", "-n", "exc", "link", "show", dev, check=False).returncode == 0:
                break
            time.sleep(0.1)
        sh("ip", "-n", "exc", "link", "set", dev, "up", check=False)
        sh("ip", "-n", "exc", "route", "replace", "10.99.0.0/24", "dev", dev)
        time.sleep(1)
        self.dev = dev
        self.pid = self.child_pid()
        return self.p.poll() is None

    def child_pid(self):
        """ip netns exec → taskset → программа: ищем процесс программы (exec, тот же pid у taskset)."""
        return self.p.pid

    def stop(self):
        sh("ip", "-n", "exc", "route", "del", "10.99.0.0/24", check=False)
        self.p.send_signal(signal.SIGTERM)
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()

    def load(self, mode, *args):
        c = ["ip", "netns", "exec", "exk", sys.executable, os.path.join(HERE, "load.py"), mode, "--plain",
             "--users", os.path.join(self.work, "nousers.json"), "--dst", DST, "--cpus", self.a.cli_cpus] + \
            [str(x) for x in args]
        r = subprocess.run(c, capture_output=True, text=True, timeout=120)
        try:
            return json.loads(r.stdout.strip().splitlines()[-1])
        except (IndexError, ValueError):
            return {"error": "no output", "stderr": r.stderr[-400:]}

    def measured(self, scn, fn):
        cpu0 = proc_cpu(self.pid)
        b0, t0 = core_busy(self.a.srv_cpu_n)
        w0 = time.monotonic()
        res = fn()
        w = time.monotonic() - w0
        cpu1 = proc_cpu(self.pid)
        b1, t1 = core_busy(self.a.srv_cpu_n)
        cpu = round(cpu1 - cpu0, 2) if cpu0 is not None and cpu1 is not None else None
        res.update(cpu_s=cpu, cpu_pct=round(100 * cpu / w, 1) if cpu is not None else None,
                   core_pct=round(100 * (b1 - b0) / max(1, t1 - t0), 1), alive=self.p.poll() is None,
                   **mem(self.pid))
        if res.get("mbps") and cpu:
            res["cpu_s_per_gbit"] = round(cpu / (res["mbps"] * w / 1000), 3)
        self.result(scn, **res)

    def run(self, name):
        S = self.a.secs
        if not self.start(name):
            self.result("start", ok=False)
            return
        self.result("idle", **mem(self.pid))
        self.measured("up1", lambda: self.load("up", "--n", 1, "--secs", S))
        self.measured("down1", lambda: self.load("down", "--n", 1, "--secs", S))
        self.measured("up8", lambda: self.load("up", "--n", 8, "--secs", S))
        self.measured("rate50", lambda: self.load("rate", "--mbps", 50, "--secs", S))
        self.measured("udp1", lambda: self.load("udp", "--n", 1, "--secs", S, "--window", 64))
        self.result("end", alive=self.p.poll() is None, **mem(self.pid))
        self.stop()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--progs", default="hev-2.19.3,hev-2.21.0,sb-system,sb-gvisor,sb-mixed")
    p.add_argument("--hev-dir", default="/opt/s242/hev")
    p.add_argument("--work", default="/tmp/s242x")
    p.add_argument("--secs", type=float, default=8)
    p.add_argument("--srv-cpu", default="0")
    p.add_argument("--proxy-cpu", default="0")
    p.add_argument("--cli-cpus", default="")
    p.add_argument("--sink-cpus", default="")
    p.add_argument("--host-tag", default="")
    a = p.parse_args()
    a.srv_cpu_n = int(a.srv_cpu)
    setup()
    e = Exits(a)
    with open(os.path.join(a.work, "nousers.json"), "w") as f:
        json.dump({"users": {}, "plain": {}}, f)
    e.start_side()
    try:
        for name in a.progs.split(","):
            try:
                e.run(name)
            except Exception as ex:     # noqa: BLE001 — стенд идёт дальше
                e.result("crash", error=repr(ex))
                try:
                    e.stop()
                except Exception:      # noqa: BLE001
                    pass
    finally:
        e.stop_side()
        for ns in ("exk", "exc", "exs"):
            sh("ip", "netns", "del", ns, check=False)


if __name__ == "__main__":
    main()

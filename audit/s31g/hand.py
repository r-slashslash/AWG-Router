"""Этап 3.1, часть 3в: сайты через посредника правил по доменам — прежний код (OLD) против нового (NEW). Виды: <old|new>-<name|addr|direct>:
name — сайт из правила на выход SOCKS5; addr — не из списка, правила по адресам ведут в выход SOCKS5; direct — не из списка, напрямую."""
import json, os, subprocess, sys, time
import stand as s
CODES = {"old": os.environ.get("OLD", "/tmp/old"), "new": os.environ.get("NEW", "/home/claude/awg-router")}

class Prog(s.Prog):
    def __init__(self, name, dev, auth=True, cap=(0, 0)):
        self.name, self.dev, self.cap = name, dev, cap
        gen, kind = name.split("-")
        env = {**os.environ, "CODE": CODES[gen], "KIND": kind, "SNICONF": f"{s.W}/sni.json"}
        self.px = s.bg("s31p", s.NT, "proxy", s.PRX, "1080", s.USER, s.PW, log="proxy")
        time.sleep(0.3)
        s.run("ip", "-n", "s31r", "route", "del", "local", "default", "dev", "lo", "table", str(s.TABLE), check=False)
        s.run("ip", "-n", "s31r", "route", "add", "local", "default", "dev", "lo", "src", "10.31.2.1", "table", str(s.TABLE))
        up, down = (c * 125000 for c in cap)
        with open(f"{s.W}/own.json", "w") as f:
            json.dump({"version": 1, "cc": "bbr", "beat": f"{s.W}/beat", "nets": ["10.31.1.0/24"],
                       "exits": {"e1": {"ip": s.PRX, "port": 1080, "user": s.USER, "password": s.PW, "burst": True, "up": up, "down": down}},
                       "listen": [{"port": 10501, "exit": "e1"}]}, f)
        self.ctl = f"{s.W}/new.sock"
        self.p = s.bg("s31r", sys.executable, "outrun.py", "--conf", f"{s.W}/own.json", "--ctl", self.ctl,
                      *(["--hand", f"{s.W}/hand.sock"] if gen == "new" else []), log="new", env=env)
        for _ in range(100):
            if os.path.exists(self.ctl) and (gen == "old" or os.path.exists(f"{s.W}/hand.sock")): break
            time.sleep(0.05)
        with open(f"{s.W}/yt", "w") as f: f.write("video.example\n")
        to = {"exit": "e1", "acct": "e1"} if gen == "new" else {"socks": {"ip": s.PRX, "port": 1080, "user": s.USER, "password": s.PW, "mark": 0}, "acct": "e1"}
        with open(f"{s.W}/sni.json", "w") as f:
            json.dump({"listen": "10.31.1.1", "port": 10443, "clients": "10.31.1.0/24", "lists": {"yt": f"{s.W}/yt"}, "stats": f"{s.W}/st.json",
                       "rates": {"e1": [up, down]} if any(cap) else {}, "sox": {"path": f"{s.W}/hand.sock", "exits": ["e1"]},
                       "policies": {"p_global": {"mark": 0xD100, "rules": [{"lists": ["yt"], "to": to}],
                                                 "acct": {"default": "e1" if kind == "addr" else "direct"}}}}, f)
        self.q = s.bg("s31r", sys.executable, "snirun.py", log="sni", env=env)
        s.nft(f"""table ip t31
delete table ip t31
table ip t31 {{
 chain c_sniff {{
  type nat hook prerouting priority dstnat; policy accept;
  iifname "{dev}" meta l4proto tcp redirect to :10443
 }}
 chain c_out {{
  type route hook output priority mangle; policy accept;
  meta mark 0xd100 meta mark set {'0x8001' if kind == 'addr' else '0x0'}
 }}
 chain c_pre {{
  type filter hook prerouting priority dstnat + 20; policy accept;
  ct status dnat return
  iifname "lo" meta mark 0x8001 meta l4proto {{ tcp, udp }} tproxy to 127.0.0.1:10501 accept
 }}
}}
""")
        time.sleep(1.0)

    def cpu(self):
        t = 0.0
        for p in (self.p, self.q):
            with open(f"/proc/{p.pid}/stat") as f:
                v = f.read().rsplit(")", 1)[1].split()
            t += (int(v[11]) + int(v[12])) / os.sysconf("SC_CLK_TCK")
        return t

    def stop(self):
        self.q.terminate(); self.q.wait()
        for x in (self.ctl, f"{s.W}/hand.sock"):
            if os.path.exists(x): os.unlink(x)
        super().stop()

s.Prog = Prog
if __name__ == "__main__":
    s.main()

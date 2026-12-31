"""Какие DNS годятся серверу за границей с клиентами из Ирана: DoH, без шифрования, 16 сайтов и иранские сайты."""
import asyncio, json, os, subprocess, sys, urllib.request
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.getcwd())
from app import dnsproxy
S = {"Cloudflare": ["1.1.1.1", "1.0.0.1"], "Google": ["8.8.8.8", "8.8.4.4"], "Quad9": ["9.9.9.9", "149.112.112.112"], "OpenDNS": ["208.67.222.222", "208.67.220.220"], "AdGuard": ["94.140.14.14", "94.140.15.15"],
     "AdGuardNoFilter": ["94.140.14.140", "94.140.14.141"], "DNS.SB": ["185.222.222.222", "45.11.45.11"], "Shecan": ["178.22.122.100", "185.51.200.2"], "Electro": ["78.157.42.100", "78.157.42.101"], "Begzar": ["185.55.226.26", "185.55.225.25"],
     "Shatel": ["85.15.1.14", "85.15.1.15"], "Pishgaman": ["5.202.100.100", "5.202.100.101"], "Asiatech": ["194.36.174.161", "178.22.122.100"]}
D = ("www.youtube.com", "www.google.com", "www.instagram.com", "www.facebook.com", "x.com", "telegram.org", "web.whatsapp.com", "discord.com", "chatgpt.com", "www.netflix.com", "www.wikipedia.org", "www.bbc.com", "meduza.io", "rutracker.org", "signal.org", "www.linkedin.com")
IR = ("www.digikala.com", "divar.ir", "www.aparat.com", "www.irna.ir", "bmi.ir", "www.shaparak.ir", "my.gov.ir", "www.varzesh3.com")
subprocess.run("sudo apt-get install -y -q dnsutils >/dev/null 2>&1", shell=True)
def ask(s, d):
    out = subprocess.run(["dig", "+short", "+time=3", "+tries=2", "A", d, "@" + s], capture_output=True, text=True).stdout.split()
    return sorted(x for x in out if x[0].isdigit() and x.count(".") == 3 and x.replace(".", "").isdigit())
def opens(s, d):
    ips = ask(s, d)
    if not ips: return "нет ответа"
    r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-m", "8", "--resolve", f"{d}:443:{ips[0]}", f"https://{d}/"])
    return "ok" if r.returncode == 0 else f"{ips[0]} curl {r.returncode}"
for name, ips in S.items():
    enc = {m: asyncio.run(dnsproxy.probe(ips, m)) for m in ("doh", "dot")}
    e = {ip: "".join(("DoH " if enc["doh"][ip]["enc"] else "", "DoT " if enc["dot"][ip]["enc"] else "", "открыто" if enc["doh"][ip]["plain"] else "МОЛЧИТ")) for ip in ips}
    with ThreadPoolExecutor(8) as pool: got = dict(zip(D, pool.map(lambda d: opens(ips[0], d), D)))
    bad = {d: v for d, v in got.items() if v != "ok"}
    print(f"RESULT {name} {json.dumps(e, ensure_ascii=False)} сайты {len(D) - len(bad)}/{len(D)} {json.dumps(bad, ensure_ascii=False)}", flush=True)
ref = {d: ask("1.1.1.1", d) for d in IR}
for name in ("Google", "Quad9", "OpenDNS", "Shecan", "Electro"):
    print(f"RESULT иранские {name}", json.dumps({d: "как у Cloudflare" if ask(S[name][0], d) == ref[d] else ask(S[name][0], d)[:2] for d in IR}, ensure_ascii=False), flush=True)
print("RESULT иранские Cloudflare", json.dumps({d: v[:2] for d, v in ref.items()}))

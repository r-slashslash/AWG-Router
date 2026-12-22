"""Issue #96: какие серверы DNS отвечают панели по DoH и DoT — по одному адресу IPv4 (так «Сервер → DNS» спрашивает сейчас) и записью с именем."""
import asyncio, os, ssl, sys, time
sys.path.insert(0, os.getcwd())
from app import dnsproxy as d
q = d.a_query("example.com")
IPS = {"Cloudflare": "1.1.1.1", "Google": "8.8.8.8", "Quad9": "9.9.9.9", "Hurricane Electric": "74.82.42.42", "Control D": "76.76.2.0",
       "Яндекс": "77.88.8.8", "AdGuard": "94.140.14.14", "OpenDNS": "208.67.222.222", "DNSPod": "1.12.12.12", "AliDNS": "223.5.5.5", "Mullvad": "194.242.2.2", "DNS.SB": "185.222.222.222", "CleanBrowsing": "185.228.168.9"}
NAMED = ["https://ordns.he.net/dns-query#74.82.42.42", "tls://ordns.he.net#74.82.42.42", "https://freedns.controld.com/p0#76.76.2.0", "tls://p0.freedns.controld.com#76.76.2.0",
         "https://freedns.controld.com/p0#76.76.2.11", "tls://p0.freedns.controld.com#76.76.2.11"]
async def ask(ip, name, port, path, mode):
    ctx = ssl.create_default_context()
    if mode == "doh":
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    t = time.monotonic()
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx, server_hostname=name), 6)
        c = d.Conn(r, w)
        if mode == "doh" and w.get_extra_info("ssl_object").selected_alpn_protocol() == "h2":
            c.h2 = d.dohttp.H2(); w.write(d.dohttp.H2_PREFACE); await w.drain()
        a = await asyncio.wait_for(d.dot_query(c, q) if mode == "dot" else d.doh_query(c, q, name, path), 6)
        return f"OK rcode={a[3] & 15} answers={int.from_bytes(a[6:8], 'big')} {1000 * (time.monotonic() - t):.0f} ms"
    except ssl.SSLCertVerificationError as e:
        return f"FAIL certificate: {e.verify_message}"
    except Exception as e:
        return f"FAIL {type(e).__name__}: {e}"[:140]
async def main():
    for n, ip in IPS.items():
        for mode, port in (("doh", 443), ("dot", 853)):
            print(f"ip    {n:20} {ip:16} {mode} {await ask(ip, d.KNOWN_NAMES.get(ip, ip), port, '/dns-query', mode)}", flush=True)
    for e in NAMED:
        kind, ip, name, port, path = d.srv(e)
        print(f"named {e:52} {await ask(ip, name, port, path, kind)}", flush=True)
asyncio.run(main())

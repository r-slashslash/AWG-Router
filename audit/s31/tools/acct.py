import sys, json, subprocess, re; sys.path.insert(0,"audit/s31"); sys.argv=["x"]
import stand
def g_a(dev,progs):
    pr=stand.Prog("own",dev)
    # второй вход программы: правило с ограничением скорости — свой порт
    conf=json.load(open(stand.W+"/own.json")); e=conf["exits"][0]; conf["exits"].append({**e,"port":10502,"rates":[0,250000]})
    pr.p.terminate(); pr.p.wait(); json.dump(conf,open(stand.W+"/own.json","w"))
    pr.p=stand.bg("s31r",sys.executable,"audit/s31/own.py",stand.W+"/own.json",log="own"); stand.time.sleep(.5)
    stand.nft(f'''table inet t31
delete table inet t31
table inet t31 {{
 set up {{ type ipv4_addr . mark; flags dynamic; }}
 set down {{ type ipv4_addr . mark; flags dynamic; }}
 chain c_pre {{ type filter hook prerouting priority mangle + 10;
  iifname "{dev}" tcp dport 5006 ct label set 65 ct label set 3 meta mark set 0x8001
  iifname "{dev}" tcp dport != 5006 ct label set 4 meta mark set 0x8001
  iifname "{dev}" meta l4proto udp ct label set 5 meta mark set 0x8001
 }}
 chain c_socks {{ type filter hook prerouting priority mangle + 20;
  meta mark 0x8001 ct label 65 meta l4proto {{ tcp, udp }} tproxy ip to 127.0.0.1:10502 accept
  meta mark 0x8001 meta l4proto {{ tcp, udp }} tproxy ip to 127.0.0.1:10501 accept
  meta mark 0x8001 meta l4proto tcp reject with tcp reset
  meta mark 0x8001 reject
 }}
 chain c_in {{ type filter hook input priority filter + 11;
  iifname "{dev}" ct label 3 update @up {{ ip saddr . 0x3 counter }}
  iifname "{dev}" ct label 4 update @up {{ ip saddr . 0x4 counter }}
  iifname "{dev}" ct label 5 update @up {{ ip saddr . 0x5 counter }}
 }}
 chain c_out {{ type filter hook output priority filter + 11;
  oifname "{dev}" ct label 3 update @down {{ ip daddr . 0x3 counter }}
  oifname "{dev}" ct label 4 update @down {{ ip daddr . 0x4 counter }}
  oifname "{dev}" ct label 5 update @down {{ ip daddr . 0x5 counter }}
 }}
}}
''')
    print("limited rule (2 Mbit/s):",stand.cli("rate","down",stand.SITE,50,6))
    print("other rule:",stand.cli("down",stand.SITE,1,1,0.2))
    print("udp:",stand.cli("udp",stand.SITE,1,500,1000,2))
    t=stand.run("nft","list","table","inet","t31",ns="s31r").stdout
    print("\n".join(re.findall(r"10\.31\.1\.2 \. 0x\S+ counter packets \d+ bytes \d+",t)))
    pr.stop()
stand.G["a"]=g_a; stand.main()

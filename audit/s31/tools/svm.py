import sys; sys.path.insert(0,"audit/s31"); sys.argv=["x"]
import stand
def st(v,k="all",n="s31r"): stand.run("sh","-c",f"echo {v[1]} > /proc/sys/net/ipv4/conf/{k}/{v[0]}",ns=n)
def t(pr,l): stand.result(case=l,tcp=stand.cli("ttfb",stand.SITE,2,2,timeout=40).get("n"),udp=stand.cli("udp",stand.SITE,1,50,100,1).get("pps"))
def g_v(dev,progs):
    pr=stand.Prog("own",dev)
    for sv in (0,1):
        for rp in (0,1,2):
            st(("src_valid_mark",sv)); st(("rp_filter",rp)); t(pr,f"src_valid_mark={sv} rp_filter={rp}, rule 'to clients'")
    code=("import socket\nout=[]\nfor typ,port in ((1,5005),(2,5004)):\n s=socket.socket(2,typ); s.setsockopt(1,36,0x8001); s.settimeout(3)\n"
          f" try:\n  s.connect(('{stand.SITE}',port)); typ==2 and s.send(b'x'*20); out.append((len(s.recv(200)),s.getsockname()[0]))\n except OSError as e: out.append(repr(e))\nprint(out)")
    print("own traffic",stand.run(sys.executable,"-c",code,ns="s31r",check=False).stdout)
    pr.stop()
stand.G["v"]=g_v
stand.cli_orig=stand.cli
stand.main()

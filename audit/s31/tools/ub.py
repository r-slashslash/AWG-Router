import sys; sys.path.insert(0,"audit/s31"); sys.argv=["x"]
import stand
def g_u(dev,progs):
    for rep in range(2):
        for n in progs:
            pr=stand.Prog(n,dev)
            for a in (("udp",stand.SITE,1,0,200,3),("udp",stand.SITE,8,0,200,3),("udp",stand.SITE,1,5000,1200,3),("udp",stand.SITE,200,2000,200,3),("udpnew",stand.SITE,200,3),("udpfan",stand.SITE,1000,3)):
                c,t=pr.cpu(),stand.time.monotonic(); r=stand.cli(*a); c=(pr.cpu()-c)/(stand.time.monotonic()-t)*100
                print(n,a[0],a[2:],"pps",r.get("pps"),"loss",r.get("loss"),"p95",r.get("p95"),"cpu_prog %.1f"%c,"us/op %.1f"%(c*1e4*(stand.time.monotonic()-t)/max(1,r.get("sent",1))/2),flush=True)
            pr.stop()
stand.G["u"]=g_u; stand.main()

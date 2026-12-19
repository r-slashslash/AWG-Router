import asyncio,socket,sys,time
sys.path.insert(0,"/home/claude/awg-router")
from app import sniproxy as s
async def main(n,rate):
    loop=asyncio.get_running_loop(); b=s.Bucket(rate); up=s.Bucket(rate)
    def tcp():
        l=socket.create_server(("127.0.0.1",0)); c=socket.create_connection(l.getsockname()); d,_=l.accept(); l.close()
        for x in (c,d): x.setblocking(False); x.setsockopt(6,1,1)
        return c,d
    got=[0]*n; ts=[]
    async def src(x):
        z=b"z"*65536
        while True: await loop.sock_sendall(x,z)
    async def dst(i,x):
        while True: got[i]+=len(await loop.sock_recv(x,262144))
    def line():   # клиент <-> (a,b) посредник (c,d) <-> сайт
        a,b1=tcp(); c,d=tcp(); act=[0]
        ts.append(asyncio.ensure_future(s.splice_pipe(b1,c,None,0,act,up))); ts.append(asyncio.ensure_future(s.splice_pipe(c,b1,None,1,act,b)))
        return a,d
    for i in range(n):
        a,d=line(); ts.append(asyncio.ensure_future(src(d))); ts.append(asyncio.ensure_future(dst(i,a)))
    a,d=line(); await asyncio.sleep(2); L=[]; end=time.monotonic()+14
    async def echo():
        while True: await loop.sock_sendall(d,await loop.sock_recv(d,100))
    ts.append(asyncio.ensure_future(echo()))
    while time.monotonic()<end:
        t=time.monotonic(); await loop.sock_sendall(a,b"p"*64); await loop.sock_recv(a,100); L.append((time.monotonic()-t)*1000); await asyncio.sleep(0.05)
    L.sort(); print(f"{n} downloads, limit {rate*8/1e6:.0f} Mbit/s: neighbour p50 {L[len(L)//2]:.0f} ms, p95 {L[int(len(L)*.95)]:.0f}, max {L[-1]:.0f}, n={len(L)}",flush=True)
    for t in ts: t.cancel()
for n,r in ((1,625000),(8,625000),(8,2500000),(8,12500000)): asyncio.run(main(n,r))

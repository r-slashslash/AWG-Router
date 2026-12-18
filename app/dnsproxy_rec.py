"""TEMPORARY (audit stand ch/1a): runs dnsproxy.py unchanged, with a record of every name and every connection to the DNS servers.
Records go to /data/rec/rec-<minute>.jsonl. Not for a release."""
import asyncio
import itertools
import json
import os
import runpy
import signal
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if __name__ == "__main__" and sys.argv[1:2] == ["--probe"]:
    sys.argv[0] = os.path.join(HERE, "dnsproxy.py")
    runpy.run_path(sys.argv[0], run_name="__main__")
    os._exit(0)
if __name__ == "__main__":
    _EARLY = []
    signal.signal(signal.SIGHUP, lambda *_: _EARLY.append(1))
sys.path.insert(0, HERE)
import dnsproxy as D  # noqa: E402

DIR = os.environ.get("REC_DIR", "/data/rec")
T = time.time
buf, ids, live, PX = [], itertools.count(1), {}, []


def log(**kw):
    buf.append(json.dumps({"t": round(T(), 4), **kw}, separators=(",", ":")))


def flush():
    if not buf or not os.path.isdir(DIR):
        buf.clear()
        return
    with open(f"{DIR}/rec-{int(T() // 60)}.jsonl", "a") as f:
        f.write("\n".join(buf) + "\n")
    buf.clear()


def err(e):
    return f"{type(e).__name__}:{str(e)[:60]}"


def tcpi(c):
    """TCP_INFO: state, retransmits now, rto ms, unacked, lost, retrans, last data sent/received ms ago, rtt ms, total retransmits."""
    try:
        s = c.writer.get_extra_info("socket")
        b = s.getsockopt(socket.IPPROTO_TCP, 11, 104)
        u = struct.unpack("8B24I", b[:104])
        return {"st": u[0], "rtx": u[2], "rto": u[8] // 1000, "un": u[12], "lost": u[14], "snd": u[17], "rcv": u[19],
                "rtt": u[23] // 1000, "tot": u[31]}
    except Exception as e:  # noqa: BLE001
        return {"x": err(e)}


class RecPool(D.Pool):
    def __init__(self, open_fn):
        async def op():
            cid, t0 = next(ids), T()
            try:
                c = await open_fn()
            except BaseException as x:
                log(e="open_fail", c=cid, ms=round((T() - t0) * 1000), x=err(x))
                raise
            c.cid, c.n, c.t0, c.busy = cid, 0, T(), 0
            c.srv = (c.writer.get_extra_info("peername") or ("?",))[0]
            live[cid] = c
            log(e="opened", c=cid, ms=round((T() - t0) * 1000), s=c.srv)
            real = c.close

            def close():
                if live.pop(cid, None) is not None:
                    log(e="close", c=cid, n=c.n, age=round(T() - c.t0, 1), idle=round(time.monotonic() - c.used, 2),
                        eof=c.reader.at_eof(), busy=bool(c.busy))
                real()
            c.close = close
            return c
        super().__init__(op)
        self.waiting = 0

    def wrap(self, fn, kind):
        t0 = T()

        async def f(c):
            c.n += 1
            c.busy = t1 = T()
            try:
                r = await fn(c)
            except BaseException as x:
                log(e="qx", k=kind, c=c.cid, nth=c.n, w=round((t1 - t0) * 1000), ms=round((T() - t1) * 1000), x=err(x),
                    eof=c.reader.at_eof(), ti=tcpi(c))
                raise
            finally:
                c.busy = 0
            if T() - t1 > 1:
                log(e="qslow", k=kind, c=c.cid, nth=c.n, ms=round((T() - t1) * 1000))
            return r
        return f

    async def run(self, fn):
        self.waiting += 1
        try:
            return await super().run(self.wrap(fn, "pool"))
        finally:
            self.waiting -= 1

    async def once(self, fn):
        return await super().once(self.wrap(fn, "once"))


D.Pool = RecPool
ask, chk, hedge, resolve, load, init = (D.Proxy._ask, D.Proxy._server_check, D.Proxy._hedge, D.Proxy.resolve, D.Proxy.load,
                                        D.Proxy.__init__)


async def _ask(self, query, q, mark, tcp, servers, server, more=False):
    t0 = T()
    r = None
    try:
        r = await ask(self, query, q, mark, tcp, servers, server, more)
        return r
    finally:
        if r is None or T() - t0 > 1:
            log(e="ask", s=server, n=q["name"], ms=round((T() - t0) * 1000), rc=None if r is None else r[3] & 15)


async def _server_check(self, key, tcp):
    t0 = T()
    ok = await chk(self, key, tcp)
    log(e="check", s=key[1], ok=ok, ms=round((T() - t0) * 1000))
    return ok


def _hedge(self, rec, *a, **kw):
    had = rec.hedge
    hedge(self, rec, *a, **kw)
    if rec.hedge is not had:
        log(e="hedge")


async def _resolve(self, query, q, ip):
    t0 = T()
    r = None
    try:
        r = await resolve(self, query, q, ip)
        return r
    finally:
        log(e="n", n=q["name"], a=round(t0, 4), ms=round((T() - t0) * 1000), rc=None if r is None else r[3] & 15)


def _load(self):
    t0 = time.monotonic()
    cnt = [0]
    real = self._reset

    def rs(*a):
        cnt[0] = 1
        return real(*a)
    self._reset = rs
    try:
        load(self)
    finally:
        del self._reset
    log(e="load", full=cnt[0], ms=round((time.monotonic() - t0) * 1000))


def __init__(self, p):
    PX.append(self)
    init(self, p)


bound = D._bound


def _bound(kind, host, port):
    """Candidate fix for the audit's finding (a bigger receive queue), only while the file data/rec/rcvbuf exists."""
    s = bound(kind, host, port)
    if kind == socket.SOCK_DGRAM and os.path.exists(f"{DIR}/rcvbuf"):
        s.setsockopt(socket.SOL_SOCKET, 33, 2 * 1024 * 1024)            # SO_RCVBUFFORCE
        print(f"rec: receive queue {s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)}", flush=True)
    return s


D._bound = _bound
D.Proxy._ask, D.Proxy._server_check, D.Proxy._hedge = _ask, _server_check, _hedge
D.Proxy.resolve, D.Proxy.load, D.Proxy.__init__ = _resolve, _load, __init__


async def tick():
    k = 0
    while True:
        t = time.monotonic()
        await asyncio.sleep(0.1)
        late = time.monotonic() - t - 0.1
        k += 1
        p = PX[0]
        stuck = [(c.cid, round(T() - c.busy, 1), tcpi(c)) for c in list(live.values()) if c.busy and T() - c.busy > 0.5]
        w = [x.waiting for x in p.pools.values()]
        if late > 0.05 or stuck or k % 10 == 0 or any(x > 16 for x in w):
            log(e="tick", late=round(late * 1000), inf=p.inflight, w=w, live=len(live), cpu=round(time.process_time(), 2),
                last=[x[1] for x, s in p.sstates.items() if s.last], stuck=stuck[:20])
        if k % 10 == 0:
            flush()


async def main():
    if globals().get("_EARLY"):
        D._EARLY_HUP = [1]
    tk = asyncio.ensure_future(tick())
    try:
        await D.main(sys.argv[1])
    finally:
        tk.cancel()
        flush()

if __name__ == "__main__":
    asyncio.run(main())
    os._exit(0)

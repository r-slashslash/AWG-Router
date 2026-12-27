from pglib import *
import socket,threading,http.client,time
# обрыв посреди ответа: свой посредник перед панелью, режет тело /api/state
CUT={"on":False}
def proxy(port,up):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",port)); s.listen(50)
    def h(c):
        try:
            d=b""
            while b"\r\n\r\n" not in d:
                x=c.recv(65536)
                if not x: return
                d+=x
            head,rest=d.split(b"\r\n\r\n",1); n=0
            for l in head.split(b"\r\n"):
                if l.lower().startswith(b"content-length:"): n=int(l.split(b":")[1])
            while len(rest)<n: rest+=c.recv(65536)
            lines=[l for l in head.split(b"\r\n") if not l.lower().startswith((b"connection:",b"accept-encoding:"))]
            u=socket.create_connection(("127.0.0.1",up)); u.sendall(b"\r\n".join(lines)+b"\r\nConnection: close\r\n\r\n"+rest)
            out=b""
            while True:
                x=u.recv(65536)
                if not x: break
                out+=x
            if CUT["on"] and b"POST /p/api/users " in lines[0]+b" ":
                c.sendall(out[:len(out)//2]); c.shutdown(socket.SHUT_RDWR)
            else: c.sendall(out)
        except Exception as e: pass
        finally: c.close()
    while True:
        c,_=s.accept(); threading.Thread(target=h,args=(c,),daemon=True).start()
threading.Thread(target=proxy,args=(18092,18082),daemon=True).start(); time.sleep(.3)
HS="()=>[document.querySelector('#state').innerText, document.querySelector('#state .dot').className, pollFails]"
with panel("http://127.0.0.1:18092/p") as pg:
    print("до:",ev(pg,HS)); CUT["on"]=True
    n=ev(pg,"()=>S.clients.length"); tab(pg,"clients"); pg.click("#add-client"); pg.fill("#n-name","Обрыв"); pg.click("#n-save"); pg.wait_for_timeout(1500)
    print("создание с оборванным ответом:",toasts(pg),"окно:",ev(pg,"()=>document.querySelector('#modal').open")); CUT["on"]=False; ev(pg,"()=>closeModal()"); ev(pg,"()=>refresh()"); pg.wait_for_timeout(700); print("клиентов было",n,"стало",ev(pg,"()=>S.clients.length"))

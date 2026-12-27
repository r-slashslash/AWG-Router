import socket, sys, time
src, dst, rate, secs, path = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), sys.argv[5]
ds = [bytes.fromhex(l) for l in open(path).read().split()][:2]; n = 0; t0 = time.time(); port = 1024
while time.time() - t0 < secs:
    while n < (time.time() - t0) * rate:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); port = port + 1 if port < 65000 else 1025
        try:
            s.bind((src, port)); s.connect((dst, 443)); s.send(ds[0]); n % 2 and s.send(ds[1])
        except OSError: pass
        s.close(); n += 1
    time.sleep(.002)
print(f"послано {n} за {time.time()-t0:.0f} с")

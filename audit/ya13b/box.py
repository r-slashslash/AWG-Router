"""box.py <папка кода> <команда…> — команда в пустой коробке: своя сеть (только lo), свои процессы, свои /tmp и /run, остальное — только чтение.
Зовётся уже внутри `unshare -nmp --fork --kill-child`. Папка /w остаётся записываемой."""
import ctypes
import fcntl
import os
import socket
import struct
import subprocess
import sys

root, cmd = sys.argv[1], sys.argv[2:]


def mnt(*a):
    subprocess.run(["mount", *a], check=True)


mnt("--make-rprivate", "/")
mnt("-t", "proc", "proc", "/proc")
rw = os.environ.get("BOX_RW", "/w")
mnt("--bind", rw, rw)
if os.environ.get("BOX_RO", "1") == "1":
    mnt("-o", "remount,bind,ro", "/")
for d in ("/tmp", "/run", "/dev/shm"):
    mnt("-t", "tmpfs", "-o", "mode=1777" if d != "/run" else "mode=755", "tmpfs", d)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
fl = struct.unpack("16sH14x", fcntl.ioctl(s, 0x8913, struct.pack("16sH14x", b"lo", 0)))[1]
fcntl.ioctl(s, 0x8914, struct.pack("16sH14x", b"lo", fl | 1))
s.close()
os.chdir(root)
ctypes.CDLL(None).umask(0o022)
os.execvp(cmd[0], cmd)

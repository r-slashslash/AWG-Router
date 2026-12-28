"""Проверка Ч, часть 4а: команда в настоящем терминале (pty), ответы — по вопросам, а не вслепую.
    ptyrun.py <журнал> <срок, с> <команда> [<regex>=><ответ>]...
Ответ — строка с \\n и \\x03 (Ctrl+C); правило срабатывает один раз на каждое новое появление своего текста. Код выхода — команды."""
import os, pty, re, select, signal, sys, time
log, limit, cmd, rules = sys.argv[1], float(sys.argv[2]), sys.argv[3], []
for r in sys.argv[4:]:
    a, b = r.split("=>", 1)
    rules.append([re.compile(a), b.encode().decode("unicode_escape").encode(), 0])
pid, fd = pty.fork()
if pid == 0:
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    os.execvp("bash", ["bash", "-c", cmd])
buf, end = "", time.time() + limit
with open(log, "ab") as f:
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 1)
        if r:
            try:
                d = os.read(fd, 65536)
            except OSError:
                break
            if not d:
                break
            f.write(d); f.flush()
            buf += d.decode("utf-8", "replace")
        for x in rules:
            m = x[0].search(buf, x[2])
            if m:
                x[2] = len(buf); time.sleep(0.7)
                f.write(b"\n<<ptyrun: " + repr(x[1]).encode() + b">>\n"); f.flush()
                if x[1] == b"<close>":      # обрыв SSH: терминал закрыт, ядро шлёт SIGHUP
                    os.close(fd); time.sleep(5)
                    try:
                        os.kill(pid, 0); os.waitpid(pid, os.WNOHANG)
                    except OSError:
                        pass
                    sys.exit(129)
                os.write(fd, x[1])
    else:
        os.kill(pid, signal.SIGKILL)
_, st = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(st) & 255)

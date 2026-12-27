"""Поломки текстов против всех файлов тестов, которые их читают. mut.py <код> <отчёт.tsv>. Каждая поломка — одна замена ровно в одном месте."""
import os, re, shutil, subprocess, sys, time
SRC, OUT = sys.argv[1], sys.argv[2]
TESTS = "tests.test_rules tests.test_v121f tests.test_v126_l tests.test_v126_t tests.test_v127_ch9 tests.test_v127_dns tests.test_v127_p2 tests.test_v127_s31h tests.test_v127_s52 tests.test_v127_sh1".split()
def rep(a, b, n=1):
    def f(t):
        assert t.count(a) >= 1, a
        i = -1
        for _ in range(n): i = t.index(a, i + 1)
        return t[:i] + b + t[i + len(a):]
    return f
def drop_line(start):
    def f(t):
        L = t.split("\n"); k = [i for i, x in enumerate(L) if x.startswith(start)]; assert k, start
        del L[k[0]]; return "\n".join(L)
    return f
M = [
 ("КОНТРОЛЬ", None, None, "без поломки"),
 ("a01", "README.ru.md", drop_line("- Отключённый клиент остаётся"), "пункт пропал в одном языке"),
 ("a02", "README.zh.md", rep("8 次密码错误", "5 次密码错误"), "число неверных паролей в zh — 5 вместо 8"),
 ("a03", "README.md", rep("lasts 4 hours", "lasts 12 hours"), "срок входа в en — 12 часов вместо 4"),
 ("a04", "README.ru.md", rep("**«Получить сертификат сейчас»**", "**«Обновить сертификат»**"), "одиночное название кнопки — не то, что в панели"),
 ("a05", "README.ru.md", rep("**«Выходы» → «Добавить выход»**", "**«Exits» → «Add exit»**"), "дорога в русском README — английскими словами"),
 ("a06", "README.fa.md", rep("**مسیریابی ← قانون‌های آماده ←", "**Routing ← Ready-made rules ←"), "дорога в персидском README — английскими словами"),
 ("a07", "README.md", rep("UDP port 443", "UDP port 443") if False else rep("the next eight (UDP)", "the next four (UDP)"), "запасных портов SOCKS5 в en — четыре вместо восьми"),
 ("a08", "README.ru.md", rep("до 32, у каждого", "до 16, у каждого"), "устройств у клиента в ru — 16 вместо 32"),
 ("a09", "README.md", rep("`/opt/awg-router/awg-server/socks`", "`/opt/awg-router/socks`"), "путь к паролям SOCKS5 в en — неверный"),
 ("a10", "README.md", rep("awg-router 2fa-off", "awg-router off-2fa"), "команда в таблице en — несуществующая"),
 ("a11", ["README.md", "README.ru.md", "README.zh.md", "README.fa.md"], rep("awg-router 2fa-off", "awg-router off-2fa"), "та же несуществующая команда на всех языках"),
 ("a12", ["README.md", "README.ru.md", "README.zh.md", "README.fa.md"], rep("/opt/awg-router/awg-server/wg", "/opt/awg-router/wg"), "неверный путь на всех языках"),
 ("a13", "README.md", rep("#the-server-connects-to-a-client-by-itself", "#the-server-connects"), "битая внутренняя ссылка"),
 ("a14", "README.zh.md", rep("docs/screenshots/ready-rules.png", "docs/screenshots/routing.png"), "другой снимок в zh"),
 ("a15", "README.fa.md", rep('<span dir="ltr">`/opt/awg-router`</span>', "`/opt/awg-router`"), "fa: путь без обёртки — на GitHub задом наперёд"),
 ("a16", "README.ru.md", rep("не подключится ни один клиент", "подключатся все клиенты"), "смысл фразы перевёрнут в ru"),
 ("a17", ["README.md", "README.ru.md", "README.zh.md", "README.fa.md"], rep("https://raw.githubusercontent.com/r-slashslash/AWG-Router/main/install.sh", "https://raw.githubusercontent.com/r-slashslash/AWG-Router/master/install.sh"), "команда установки ведёт не туда на всех языках"),
 ("a18", "README.ru.md", rep("https://raw.githubusercontent.com/r-slashslash/AWG-Router/main/install.sh", "https://raw.githubusercontent.com/r-slashslash/AWG-Router/master/install.sh"), "команда установки ведёт не туда в ru"),
 ("a19", "README.ru.md", rep('issues/67">#67', 'issues/76">#76'), "номер issue в благодарностях ru — другой"),
 ("b01", "release-notes/v1.27.0.md", rep("@hehmonke (#71)", "@hehmonke (#17)"), "номер PR в одном языке — другой"),
 ("b02", "release-notes/v1.27.0.md", rep("12 → 200 Mbit/s", "12 → 900 Mbit/s"), "число скорости в en — другое"),
 ("b03", "release-notes/v1.27.0.md", rep("**«Сервер» → «Серверы DNS»**", "**«Сервер» → «DNS серверы»**"), "дорога в выпуске ru — не словами панели"),
 ("b04", "release-notes/v1.27.0.md", rep("- **Запасной адрес** выхода не действует, а выходы SOCKS5 снова медленные.", ""), "строка «Возврата» пропала в ru"),
 ("b05", "CHANGELOG.md", rep("### Going back to 1.26.0", "### Rollback"), "раздел возврата в CHANGELOG переименован"),
 ("b06", "CHANGELOG.md", rep("- **Reverse exits don't connect**", "- **Reverse exits connect**"), "CHANGELOG: возврат говорит неправду"),
 ("b07", "release-notes/v1.27.0.md", rep('<a id="zh"></a>', '<a id="cn"></a>'), "ссылка на китайскую часть выпуска ведёт в никуда"),
 ("c01", "SECURITY.md", rep("/opt/awg-router/app/version.py", "/opt/awg-router/version.py"), "команда версии в SECURITY — неверная"),
 ("c02", "docs/ARCHITECTURE.md", rep("`app/nftread.py`", "`app/nftreader.py`") , "ARCHITECTURE называет файл, которого нет"),
 ("c03", "CONTRIBUTING.md", rep("app/static/i18n.js", "app/i18n.js"), "CONTRIBUTING: словари не там"),
 ("c04", ".github/ISSUE_TEMPLATE/bug_report.yml", rep("grep VERSION /opt/awg-router/app/version.py", "grep VERSION /opt/version.py"), "команда версии в форме issue — неверная"),
 ("d01", "tools/screenshots/gif.py", rep("In Docker containers (recommended)", "In a Docker container (recommended)"), "строка показа установки — не слова install.sh"),
 ("d02", "tools/screenshots/gif.py", rep('("  Password: [b]{PASSWORD}[/]", 0)', "") if False else rep("Installing Docker buildx 0.39.1", "Installing Docker buildx 0.38.1"), "версия buildx в показе — прежняя"),
 ("d03", "install.sh", rep('echo "  Show this again: awg-router info"', 'echo "  See it again: awg-router info"'), "последний экран установщика сменился — показ старый"),
 ("d04", "docs/screenshots/server.png", "delete", "снимок пропал"),
]
if __name__ == "__main__":
    want = set(sys.argv[3:])
    with open(OUT, "a", encoding="utf-8") as rep_f:
        for code, files, fn, what in M:
            if want and code not in want: continue
            d = "/tmp/mut11b"; shutil.rmtree(d, ignore_errors=True)
            shutil.copytree(SRC, d, ignore=shutil.ignore_patterns(".git", "audit", "__pycache__"))
            for f in ([files] if isinstance(files, str) else files or []):
                p = os.path.join(d, f)
                if fn == "delete": os.remove(p); continue
                t = open(p, encoding="utf-8").read(); u = fn(t); assert u != t, code
                open(p, "w", encoding="utf-8").write(u)
            t0 = time.time()
            r = subprocess.run([sys.executable, "-m", "unittest", *TESTS], cwd=d, capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "HOME": "/tmp"})
            bad = sorted(set(re.findall(r"(?m)^(?:FAIL|ERROR): (\w+) \((\S+?)\)", r.stderr)))
            res = "поймана " + ", ".join(f"{b.split('.')[1]}.{a}" for a, b in bad[:3]) if bad else ("ВЫЖИЛА" if r.returncode == 0 else "? " + r.stderr[-200:])
            line = f"{code}\t{res}\t{what}\t{time.time() - t0:.0f} с"
            print(line, flush=True); rep_f.write(line + "\n"); rep_f.flush()

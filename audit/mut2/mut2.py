"""Поломки защит части 2 решений по проверке Ц (вне репозитория). Запуск: python3 mut2.py <клон> [номера]."""
import os, shutil, subprocess, sys, tempfile

M = {
 1: ("install.sh", '''outlive a rollback, so it has clients)
        wg_host_down
''', '''outlive a rollback, so it has clients)
        :
''', "Ц3-01а: при неудаче app.leave служба не уходит"),
 2: ("install.sh", '''      ip link del awgw0 >/dev/null 2>&1
      rm -f "$(dirname "$wgu")/multi-user.target.wants/awg-router-wg.service"''',
     '''      rm -f "$wgu"
      ip link del awgw0 >/dev/null 2>&1
      rm -f "$(dirname "$wgu")/multi-user.target.wants/awg-router-wg.service"''', "Ц3-01б: отказ — файл службы удаляется"),
 3: ("install.sh", '''      ip link del awgw0 >/dev/null 2>&1
      rm -f "$(dirname''', '''      rm -f "$(dirname''', "Ц3-01б: отказ — интерфейс остаётся"),
 4: ("install.sh", '''      rm -f "$(dirname "$wgu")/multi-user.target.wants/awg-router-wg.service"
''', "", "Ц3-01б: отказ — автозапуск при загрузке остаётся"),
 5: ("install.sh", '''      warn "The WireGuard service awg-router-wg could not be stopped''', '''      : "The WireGuard service awg-router-wg could not be stopped''', "Ц3-01б: отказ — молча"),
 6: ("install.sh", '''      rc=1
    fi
  fi
  rm -f "$wgd"/awgr-hold-*.nft''', '''      rc=0
    fi
  fi
  rm -f "$wgd"/awgr-hold-*.nft''', "Ц3-01б: отказ — код 0"),
 7: ("install.sh", '''      [ -n "${WG_BIN:-}" ] && rm -rf "$WG_BIN"
''', "", "Ц2-03: служба ушла — программы остаются"),
 8: ("install.sh", '''      ip link del awgw0 >/dev/null 2>&1
''', '''      ip link del awgw0 >/dev/null 2>&1
      rm -rf "$WG_BIN"
''', "Ц2-03: отказ — программы прочь (ExecStop без них)"),
 9: ("install.sh", '''if [ "$AWG_MODE" = host ] && has_1270 "$DIR" router; then''',
     '''if [ "$AWG_MODE" = host ] && { docker container inspect "$ROUTER" >/dev/null 2>&1 || docker network inspect "$LINK_NET" >/dev/null 2>&1; }; then''',
     "Ц3-02: режим хоста — прежнее условие"),
 10: ("install.sh", '''      || [ -f "$1/data/link.json" ] || docker container inspect awg-router-wg >/dev/null 2>&1; then''',
      '''      || [ -f "$1/data/link.json" ]; then''', "Ц3-05: has_1270 без контейнера WireGuard"),
 11: ("install.sh", '''      || [ -f "$1/data/link.json" ] || docker container inspect awg-router-wg''',
      '''      || docker container inspect awg-router-wg''', "Ц3-05: has_1270 без link.json"),
 12: ("install.sh", '''  [ "${2:-}" != router ] && [ -f "${WG_UNIT_FILE''', '''  [ -f "${WG_UNIT_FILE''', "Ц3-05: has_1270 router считает службу хоста"),
 13: ("install.sh", '''    if [ "$(old_panel_router)" = no ] && has_1270 "$DIR"; then''',
      '''    if [ "$(old_panel_router)" = no ] && { has_1270 "$DIR" router || [ -f "${WG_UNIT_FILE:-/etc/systemd/system/awg-router-wg.service}" ]; }; then''',
      "Ц3-05: «не запустилась» — своё условие"),
 14: ("install.sh", '''  has_1270 "$1" || return 0
''', '''  docker container inspect awg-router-net >/dev/null 2>&1 || [ -f "${WG_UNIT_FILE:-/etc/systemd/system/awg-router-wg.service}" ] || return 0
''', "Ц3-05: откат — свой список"),
 15: ("app/wginput.py", '''Environment=PATH={UNIT_PATH}
''', "", "Ц2-03: служба без PATH своей папки"),
 16: ("app/wginput.py", '''exec {system.WG_BIN_DIR}/wg-quick up''', '''exec {HOST_BIN}/wg-quick up''', "Ц2-03: служба зовёт wg-quick из /usr/local/bin"),
 17: ("app/system.py", '''[(n, WG_BIN_DIR) for n in WG_PROGRAMS]''', '''[(n, HOST_BIN_DIR) for n in WG_PROGRAMS]''', "Ц2-03: wg ставится в /usr/local/bin"),
 18: ("app/wginput.py", '''    _drop_programs()
    return [f"the WireGuard server on the host''', '''    return [f"the WireGuard server on the host''', "Ц2-03: откат не убирает папку программ"),
 19: ("app/wginput.py", '''        return ["the WireGuard programs of the panel on the host are removed"] if _drop_programs() else []''',
      '''        return []''', "Ц2-03: без службы папка остаётся"),
 20: ("app/wginput.py", '''    try:
        shutil.rmtree(p)
    except OSError as e:''', '''    try:
        shutil.rmtree(p)
    except KeyError as e:''', "Ц2-03: ошибка папки обрывает откат"),
 21: ("app/system.py", '''        self._bin, self._bin_ok = (WG_BIN if kind == "wireguard" else "awg"), True''',
      '''        self._bin, self._bin_ok = ("wg" if kind == "wireguard" else "awg"), True''', "Ц2-03: панель зовёт wg по имени"),
 22: ("install.sh", '''  rm -f "$HOST_UNIT" "$HOST_BIN/awg" "$HOST_BIN/awg-quick" "$HOST_BIN/amneziawg-go"
''', '''  rm -f "$HOST_UNIT" "$HOST_BIN/awg" "$HOST_BIN/awg-quick" "$HOST_BIN/amneziawg-go" "$HOST_BIN/wg" "$HOST_BIN/wg-quick"
''', "Ц2-03: удаление убирает чужой wg"),
 23: ("install.sh", '''WG_BIN="/usr/local/lib/awg-router" ''', '''WG_BIN="/usr/local/lib/awgr" ''', "Ц2-03: установщик не знает папку панели"),
 24: ("app/uninstall.py", '''        print(f"Could not remove the WireGuard server on the host: {uitext.text('en', msg_of(e))}")''',
      '''        print(f"Could not remove the WireGuard server on the host: {uitext.text('en', msg_of(e))}")
        return 1''', "Ц3-03 M22: отказ службы обрывает снятие правил"),
 25: ("app/system.py", '''            if not info or st.get("Running") or st.get("Status") != "exited" or _stopped_by_hand(info):
                continue
            docker_api("POST", f"/containers/{q(name)}/start", timeout=40)''',
      '''            if not info or st.get("Running") or st.get("Status") not in ("exited", "created", "dead") or _stopped_by_hand(info):
                continue
            docker_api("POST", f"/containers/{q(name)}/start", timeout=40)''', "Ц3-03 M24: запуск не только exited"),
 26: ("install.sh", '''[ -n "$DIR" ] && [ "$DIR" != / ] && [ -f "$DIR/docker-compose.yml" ]; then
    rm -rf "$wgd"''', '''[ -n "$DIR" ] && [ "$DIR" != / ]; then
    rm -rf "$wgd"''', "Ц3-03 M35: ключи WG не только в папке панели"),
 27: ("app/wginput.py", '''os.path.exists(config.HOST_ROOT + f"{system.WG_BIN_DIR}/{n}") for n in system.WG_PROGRAMS''',
      '''os.path.exists(config.HOST_ROOT + f"{HOST_BIN}/{n}") for n in system.WG_PROGRAMS''', "Ц2-03: ensure_host смотрит /usr/local/bin"),
 28: ("install.sh", '''  wg_host_down && ok "Done"''', '''  wg_host_down; ok "Done"''', "Ц3-01б: обратный переход — «Done» при отказе"),
}
TESTS = ["tests.test_v127_ts2", "tests.test_v127_wg3c", "tests.test_v127_wg3", "tests.test_v127_installer",
         "tests.test_v127_f2", "tests.test_v127_wg2", "tests.test_v127_wg2b", "tests.test_movehost", "tests.test_v127_kh",
         "tests.test_v127_ts", "tests.test_v127_wg"]

def main():
    src = sys.argv[1]
    nums = [int(x) for x in sys.argv[2:]] or sorted(M)
    base = tempfile.mkdtemp()
    clean = os.path.join(base, "c")
    shutil.copytree(src, clean, ignore=shutil.ignore_patterns(".git"))
    for n in nums:
        f, a, b, what = M[n]
        d = os.path.join(base, f"m{n}")
        shutil.copytree(clean, d)
        p = os.path.join(d, f)
        s = open(p).read()
        if s.count(a) != 1:
            print(f"M{n:02d} BAD PATTERN ({s.count(a)}) {what}", flush=True)
            continue
        open(p, "w").write(s.replace(a, b))
        r = subprocess.run([sys.executable, "-m", "unittest", *TESTS], cwd=d, capture_output=True, text=True, timeout=900)
        last = [ln for ln in r.stderr.splitlines() if ln.startswith(("FAILED", "OK"))][-1:]
        fails = sorted({ln.split("(")[1].split(")")[0].split(".")[-1] + "." + ln.split()[1]
                        for ln in r.stderr.splitlines() if ln.startswith(("FAIL:", "ERROR:"))})[:4]
        print(f"M{n:02d} {'caught' if r.returncode else 'MISSED'} {what} — {last[0] if last else '?'} {fails}", flush=True)
        shutil.rmtree(d)
    shutil.rmtree(base)

main()

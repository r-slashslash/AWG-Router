# shellcheck shell=bash
# ВРЕМЕННЫЙ (этап 3.1, «перед передачей»): почему 1.27.0 на одном ядре медленнее 1.26.0. Подключается из audit/vps25/vps.sh после
# audit/s31h/vsx.sh (сайт, клиент usp, выход — как у sxspeed). Шаги: sxdiag <метка> — что проходит пакет (state.py), куда уходит
# процессор в покое и под нагрузкой (cpudiag.py: процессы, их дети, потоки app.main, softirq), perf (если есть), и скорость
# «панель работает» против «программы панели заморожены» (docker pause: ядро ведёт пакеты так же, Python панели стоит) рядом, два круга.
# perfin / perfout — linux-tools на время стенда (слово perf:yes), список пакетов до — в $SNAP, после — ровно новые прочь.
DG=$SRC/audit/s31o
vdg_buf() { if [ "$1" = 32 ]; then vsx_buf 1024 256; else vsx_buf 2048 1024; fi; }
vdg_one() { # $1 режим строки, $2 метка, $3 загрузок — одна загрузка 12 с с разбором процессора
  vdg_buf "$3"
  python3 "$DG/cpudiag.py" "$MODE" "$2" 0 ip netns exec usp env HOSTHDR=x.test "$P/bin/nt" down "$S7" "$3" 12 5 2>&1 | noip | tee -a "$L/results.txt"
}
vdg_perf() { # $1 метка: perf всей машины 10 с посреди восьми загрузок
  command -v perf >/dev/null || { res "$1: diag perf: no perf"; return 0; }
  vdg_buf 8
  ip netns exec usp env HOSTHDR=x.test "$P/bin/nt" down "$S7" 8 14 5 >/dev/null 2>&1 & local p=$!
  sleep 2; perf record -q -a -g -F 499 -o "$L/perf.data" -- sleep 10 >/dev/null 2>&1; wait "$p"
  perf report -i "$L/perf.data" --stdio --no-children --sort sym -g none --percent-limit 0.3 2>/dev/null | grep -vE '^#|^$' | head -90 | sed "s|^|PERF $1 sym |"
  perf report -i "$L/perf.data" --stdio --no-children --sort comm,dso -g none --percent-limit 0.5 2>/dev/null | grep -vE '^#|^$' | head -40 | sed "s|^|PERF $1 dso |"
  # кто зовёт самые дорогие функции netfilter и маршрута (сколько из них — из каких хуков)
  perf report -i "$L/perf.data" --stdio --no-children --sort sym -G --percent-limit 1.5 \
    --symbol-filter=nft_do_chain 2>/dev/null | grep -vE '^#|^$' | head -60 | sed "s|^|PERF $1 nft |"
  rm -f "$L/perf.data"
}
vsx_diag() { # $1 метка (1.26.0 | branch)
  local f=$L/state-${1// /_}.txt r s n
  vsx_stop; vsx_load
  python3 "$DG/state.py" 2>&1 | noip >"$f"
  res "$1: diag state: $(grep -c . "$f") lines"
  sed "s|^|STATE $1 |" "$f"
  python3 "$DG/cpudiag.py" "$MODE" "$1 idle 30 s" 30 2>&1 | noip | tee -a "$L/results.txt"
  vdg_one "$MODE" "$1 running plain x8" 8
  vdg_perf "$1"
  for r in 1 2; do for s in running paused; do
    if [ "$s" = paused ]; then docker pause awg-router >/dev/null 2>&1 || res "$1: FAIL diag docker pause"; fi
    for n in 1 8 32; do vdg_one "$MODE" "$1 $s round $r plain x$n" "$n"; sleep 3; done
    if [ "$s" = paused ]; then docker unpause awg-router >/dev/null 2>&1; fi
  done; done
  docker unpause awg-router >/dev/null 2>&1
  python3 "$DG/cpudiag.py" "$MODE" "$1 idle again 20 s" 20 2>&1 | noip | tee -a "$L/results.txt"
  return 0
}
vsx_diffstate() { # обе сводки рядом
  local a=$L/state-1.26.0.txt b=$L/state-branch.txt
  [ -f "$a" ] && [ -f "$b" ] || { res "diag diff: a state file is missing"; return 0; }
  res "diag diff: $(diff "$a" "$b" | grep -c '^[<>]') lines differ"
  diff "$a" "$b" | sed 's/^/STATEDIFF /'
  return 0
}
vsx_perfin() {
  command -v perf >/dev/null && perf --version >/dev/null 2>&1 && { res "perfin: perf is already here"; return 0; }
  mkdir -p "$SNAP"; dpkg-query -W -f='${Package}\n' | sort >"$SNAP/pkgs-before-perf"
  timeout 420 apt-get install -y -q --no-install-recommends "linux-tools-$(uname -r)" linux-tools-common >"$L/perfin.log" 2>&1
  res "perfin: rc $? perf $(perf --version 2>&1 | head -1), new packages: $(dpkg-query -W -f='${Package}\n' | sort | comm -13 "$SNAP/pkgs-before-perf" - | tr '\n' ' ')"
}
vsx_perfout() {
  [ -f "$SNAP/pkgs-before-perf" ] || { res "perfout: nothing was installed by the stand"; return 0; }
  local new; new=$(dpkg-query -W -f='${Package}\n' | sort | comm -13 "$SNAP/pkgs-before-perf" -)
  # shellcheck disable=SC2086
  [ -n "$new" ] && timeout 300 apt-get purge -y -q $new >"$L/perfout.log" 2>&1
  res "perfout: purged [$(echo "$new" | tr '\n' ' ')] left new: [$(dpkg-query -W -f='${Package}=${db:Status-Abbrev}\n' | grep -v '=un\|=rc' | cut -d= -f1 | sort | comm -13 "$SNAP/pkgs-before-perf" - | tr '\n' ' ')]"
  rm -f "$SNAP/pkgs-before-perf"
}
# Круг 2: правила как есть (без элементов наборов), perf со стеками — netfilter по хукам (perfagg.py), скорость с замороженной
# панелью; на ветке ещё раз — с выключенным сервером WireGuard (после обновления с 1.26.0 он включён сам: второй интерфейс клиентов).
vdg_rules() { # $1 метка
  local t; for t in awgr awgr_acct awgr_racct; do nft -t list table ip "$t" 2>/dev/null | noip | sed "s|^|RULES $1 $t |"; done
  iptables-nft-save -t filter 2>/dev/null | grep -E '^-A (FORWARD|DOCKER-USER|DOCKER-FORWARD|ufw-before-forward|ufw-after-forward|ufw-user-forward|ufw-reject-forward|ufw-track-forward|ufw-logging-forward|ufw-after-logging-forward|ufw-before-logging-forward|ufw-skip-to-policy-forward) ' | noip | sed "s|^|RULES $1 iptables |"
  iptables-nft-save -t nat 2>/dev/null | grep '^-A POSTROUTING' | noip | sed "s|^|RULES $1 iptables-nat |"
}
vdg_perf2() { # $1 метка: perf 15 с, 2999 Гц, стеки — разбор по хукам
  command -v perf >/dev/null || { res "$1: diag perf: no perf"; return 0; }
  vdg_buf 8
  ip netns exec usp env HOSTHDR=x.test "$P/bin/nt" down "$S7" 8 19 5 >/dev/null 2>&1 & local p=$!
  sleep 2; perf record -q -a -g -F 2999 -o "$L/perf.data" -- sleep 15 >/dev/null 2>&1; wait "$p"
  perf script -i "$L/perf.data" -F comm,ip,sym 2>/dev/null | python3 "$DG/perfagg.py" "$1"
  perf report -i "$L/perf.data" --stdio --no-children --sort sym -g none --percent-limit 0.15 2>/dev/null | grep -vE '^#|^$' | head -120 | sed "s|^|PERF $1 sym |"
  rm -f "$L/perf.data"
}
vsx_diag2() { # $1 метка
  local r n
  vsx_stop; vsx_load
  vdg_rules "$1"
  vdg_perf2 "$1"
  for r in 1 2; do
    docker pause awg-router >/dev/null 2>&1 || res "$1: FAIL diag docker pause"
    for n in 8 32; do vdg_one "$MODE" "$1 paused round $r plain x$n" "$n"; sleep 3; done
    docker unpause awg-router >/dev/null 2>&1
    sleep 5
  done
  docker unpause awg-router >/dev/null 2>&1
  return 0
}
vsx_wgoff() { # на ветке: сервер WireGuard выключить, круг 2 ещё раз, включить снова
  res "diag wg off: $(api PUT server '{"wg": {"on": false}}' | head -c 160 | noip)"
  local i; for i in $(seq 1 40); do ip link show awgw0 >/dev/null 2>&1 || break; sleep 1; done
  sleep 15; res "diag wg off: awgw0 $(ip link show awgw0 >/dev/null 2>&1 && echo still there || echo gone after ${i}s)"
  vsx_diag2 "branch, WireGuard off"
  res "diag wg on: $(api PUT server '{"wg": {"on": true}}' | head -c 160 | noip)"
  sleep 20
}

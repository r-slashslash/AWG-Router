"""Что видит клиент на порту 443 этого сервера в миг, когда правило по сайтам встаёт: вставляет в tests/e2e/restart.sh съёмку (стенд)."""
p = "tests/e2e/restart.sh"
s = open(p, encoding="utf-8").read()
TRACE = r'''
trace_443() { # восемь раз: правила нет — правило есть; каждые ~20 мс — по адресу, по имени, закрытый сайт
  local id k t0 now a n b was line
  id=$(api GET state | jq_py '[l["id"] for l in d["lists"] if l["name"] == "e2e"][0]')
  for k in $(seq 1 8); do
    api PUT routing '{"default": "direct", "balance": {"on": false, "skip": []}, "rules": []}' >/dev/null; sleep 4
    id=$(api POST lists '{"kind": "domains", "name": "e2e", "source": "blocked.test"}' | jq_py 'd["id"]')
    t0=$(date +%s%N)
    api PUT routing "{\"default\": \"direct\", \"balance\": {\"on\": false, \"skip\": []}, \"rules\": [{\"lists\": [\"$id\"], \"outbound\": \"block\"}]}" >/dev/null
    was=""; line=""; cnt=0
    while :; do
      now=$(( ($(date +%s%N) - t0) / 1000000 )); [ "$now" -lt 6000 ] || break
      a=0; n=0; b=0; tls_get "" && a=1; tls_get panel.test && n=1; tls_get blocked.test && b=1; cnt=$((cnt + 1))
      [ "$a$n$b" = "$was" ] || { line="$line ${now}ms=$a$n$b"; was="$a$n$b"; }
    done
    echo "  TRACE $k (address, name, blocked; $cnt tries):$line"
  done
}
'''
assert s.count("\npanel_443() {") == 1 and s.count("\n  panel_443\n") == 1
s = s.replace("\npanel_443() {", TRACE + "\npanel_443() {").replace("\n  panel_443\n", "\n  panel_443\n  trace_443\n")
open(p, "w", encoding="utf-8").write(s)

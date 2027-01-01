set -u
say() { echo "RESULT $*"; }
for i in python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b; do
  docker run --rm "$i" sh -c 'echo "RESULT python image: $(python3 -VV | tr "\n" " "), $(cat /etc/alpine-release), $(python3 -c "import ssl; print(ssl.OPENSSL_VERSION)")"; apk list -I 2>/dev/null | sort' >"/tmp/p-${i: -6}"; grep RESULT "/tmp/p-${i: -6}"
done
f=(/tmp/p-*); diff <(grep -v RESULT "${f[0]}") <(grep -v RESULT "${f[1]}") | grep '^[<>]' | sed 's/^/RESULT python image packages: /'
for i in golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa; do
  say "go image: $(docker run --rm "$i" go version), $(docker run --rm "$i" cat /etc/alpine-release)"
done
sudo modprobe wireguard; docker pull -q "$PANEL" >/dev/null; docker image inspect -f 'RESULT image {{.Architecture}} {{.Size}} bytes' "$PANEL"
docker run --rm --entrypoint sh "$PANEL" -c 'ls -l /usr/bin/wg /usr/bin/wg-quick /opt/awg-router/bin; wg --version; awg --version; amneziawg-go --version | head -2; readlink -f $(command -v wg) $(command -v wg-quick)' | sed 's/^/RESULT /'
. /etc/os-release; say "$PRETTY_NAME: profiles $(sudo cat /sys/kernel/security/apparmor/profiles | wc -l)"
# какие программы образа берёт чужой профиль: настоящий путь каждой программы в контейнере панели — по всем профилям системы
docker run --rm --entrypoint sh "$PANEL" -c 'for d in /bin /sbin /usr/bin /usr/sbin /usr/local/bin /opt/awg-router/bin; do ls -d $d/* 2>/dev/null; done | while read -r f; do readlink -f "$f"; done' | sort -u >/tmp/bins
sudo python3 - /tmp/bins <<'PY'
import glob, re, sys
bins = open(sys.argv[1]).read().split(); hit = {}; n = 0
for f in glob.glob("/etc/apparmor.d/*"):
    try: t = open(f, errors="replace").read()
    except OSError: continue
    for m in re.finditer(r"^\s*(?:profile\s+(\S+)\s+)?(\"?/[^\s{]*(?:\{[^}]*\}[^\s{]*)*)\s*(?:xattrs=\S+\s*)?(?:flags=\(([^)]*)\))?\s*\{", t, re.M):
        n += 1
        pat = m[2].strip('"'); rx = re.sub(r"@\{\w+\}", ".*", pat); rx = re.escape(rx).replace(r"\.\*", ".*").replace(r"\*\*", ".*").replace(r"\*", "[^/]*").replace(r"\{", "(?:").replace(r"\}", ")").replace(",", "|")
        for b in bins:
            if re.fullmatch(rx, b): hit.setdefault((f.split("/")[-1], m[3] or "enforce"), []).append(b)
print("RESULT profiles with a path:", n, "programs of the image:", len(bins))
for k, v in sorted(hit.items()): print("RESULT the system's profile", *k, "takes", " ".join(v)[:200])
if not hit: print("RESULT no profile of the system takes a program of the image")
PY
# настоящая проверка: привилегированный контейнер, как панель; wg по обычному имени читает файл из /run
docker run --rm --privileged --entrypoint sh "$PANEL" -c 'mkdir -p /run/awgr; printf "[Interface]\nPrivateKey = %s\n" "$(awg genkey)" >/run/awgr/t.conf; ip link add aat type wireguard && wg setconf aat /run/awgr/t.conf; echo "RESULT wg setconf from /run/awgr: rc=$?"; cp /opt/awg-router/bin/wg /usr/bin/wg.x; rm /usr/bin/wg; mv /usr/bin/wg.x /usr/bin/wg; wg setconf aat /run/awgr/t.conf; echo "RESULT the same program lying in /usr/bin/wg: rc=$?"; ip link del aat'
sudo journalctl -k --no-pager | grep -c 'apparmor="DENIED".*profile="wg' | sed 's/^/RESULT denials of the profile wg: /'

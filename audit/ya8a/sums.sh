#!/usr/bin/env bash
# ВРЕМЕННО, проверка Я, часть 8а: закреплённые версии и отпечатки — против того, что отдают сами проекты. Только чтение.
cd "$(dirname "$0")/../.." || exit 1
c=$(sed -n 's/^COMPOSE_VERSION=//p' install.sh); b=$(sed -n 's/^BUILDX_VERSION=//p' install.sh); echo "Compose $c, buildx $b"
curl -fsSL "https://github.com/docker/compose/releases/download/$c/checksums.txt" -o c.txt; curl -fsSL "https://github.com/docker/buildx/releases/download/$b/checksums.txt" -o b.txt; wc -l c.txt b.txt
grep -oE '\b[0-9a-f]{64}\b' install.sh | sort -u | while read -r s; do
  w=$(grep -h "$s" c.txt b.txt | awk '{print $2}' | tr '\n' ' '); l=$(grep -n "$s" install.sh | cut -d: -f1 | tr '\n' ' ')
  echo "RESULT sum ${s:0:12} (install.sh:$l) — ${w:-NOT in the checksums of the project}"
done
for a in x86_64 aarch64 armv7 armv6 ppc64le s390x riscv64; do echo "compose $a: $(grep " .*docker-compose-linux-$a\$" c.txt | cut -c1-12)"; done
grep -oE '[a-z0-9./-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}' Dockerfile | sort -u | while read -r i; do
  p=$(docker buildx imagetools inspect --raw "$i" 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(sorted({m["platform"]["os"]+"/"+m["platform"]["architecture"] for m in d.get("manifests", []) if m["platform"]["os"] != "unknown"})) or "ONE platform only")')
  now=$(docker buildx imagetools inspect "${i%@*}" --format '{{.Manifest.Digest}}' 2>/dev/null)
  echo "RESULT image ${i%@*}: platforms: $p; the tag now points to $([ "$now" = "${i#*@}" ] && echo the same || echo "another ${now:7:12}")"
done
grep -rhoE 'uses: [^ ]+@[0-9a-f]{40} +# .*' .github/workflows/{e2e,release,upstream,net-tests,codeql}.yml | sort | uniq -c | while read -r n _ u _ t; do
  r=$(echo "$u" | cut -d@ -f1 | cut -d/ -f1-2); s=${u#*@}; v=$(git ls-remote "https://github.com/$r" "refs/tags/$t" "refs/tags/$t^{}" "refs/tags/$t.*" "refs/tags/$t.*^{}" 2>/dev/null | grep "$s" | awk '{print $2}' | tr '\n' ' ')
  echo "RESULT action $r # $t ×$n: ${s:0:8} $([ -n "$v" ] && echo "is $v" || echo "is NOT any tag $t or $t.*")"
done
grep -rhE 'uses: ' .github/workflows/{e2e,release,upstream,net-tests,codeql}.yml | grep -vE '@[0-9a-f]{40}|uses: \./' | sed 's/^/RESULT action without a hash: /'
echo "== upstream.py"; python3 tools/upstream.py --out up; echo "rc=$?"; cat up/title up/body.md 2>/dev/null
echo "== the module: what the PPA gives"; for s in focal jammy noble; do v=$(curl -fsSL "https://ppa.launchpadcontent.net/amnezia/ppa/ubuntu/dists/$s/main/binary-amd64/Packages.gz" 2>/dev/null | gunzip 2>/dev/null | awk '/^Package: amneziawg-dkms$/ {f=1} f && /^Version:/ {print $2; f=0}' | tr '\n' ' '); echo "RESULT ppa $s: ${v:-nothing}"; done
echo "== the ready image of the release 1.26.0"; curl -fsSL https://github.com/r-slashslash/AWG-Router/releases/download/v1.26.0/awg-router.tar.gz | tar -xzO awg-router/IMAGES | while IFS== read -r k v; do echo "RESULT $k: $(docker buildx imagetools inspect --raw "$v" 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(sorted({m["platform"]["architecture"] for m in d.get("manifests", []) if m["platform"]["os"] != "unknown"})))')"; done

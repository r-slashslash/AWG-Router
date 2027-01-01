"""Стенд чата 6д: задания try и fresh — слово в слово из release.yml, образ и архив — как у задания draft, но с меткой audit-yafix-6e.
gen.py <ветка> → .github/workflows/audit-yafix-6e.yml. Слова в сообщении коммита: try:yes; fresh:yes; look:yes; — что гонять."""
import re
import sys
rel = open(".github/workflows/release.yml", encoding="utf-8").read()
job = {m[1]: m[0] for m in re.finditer(r"(?ms)^  ([\w-]+):\n.*?(?=^  \S|\Z)", rel[rel.index("\njobs:\n") + 7:])}
draft = job["draft"]
def use(name):
    return re.search(rf"(?m)^      - uses: ({re.escape(name)}@\w+)", draft)[1]
out = f"""# ВРЕМЕННЫЙ стенд исправлений Я, чат 6д (сделан audit/r6e/gen.py из release.yml). Удалить с ветками audit-tmp-yafix-6e-*; метка audit-yafix-6e в ghcr.io
name: audit-yafix-6e
on:
  push:
    branches: [{sys.argv[1]}]
permissions:
  contents: read
jobs:
  draft:
    if: contains(github.event.head_commit.message, 'yes;')
    runs-on: ubuntu-latest
    timeout-minutes: 60
    permissions:
      contents: read
      packages: write
    outputs:
      state: none
      ver: ${{{{ steps.v.outputs.ver }}}}
      panel: ${{{{ steps.panel.outputs.digest }}}}
    steps:
      - uses: {use('actions/checkout')}
        with:
          persist-credentials: false
      - id: v
        run: echo "ver=$(sed -n 's/^VERSION = "\\(.*\\)"$/\\1/p' app/version.py)" >>"$GITHUB_OUTPUT"
      - uses: {use('docker/setup-qemu-action')}
        with:
          image: {re.search(r"image: (tonistiigi/binfmt:[^ ]*)", draft)[1].strip()}
      - uses: {use('docker/setup-buildx-action')}
        with:
          driver-opts: {re.search(r"driver-opts: (.*)", draft)[1]}
      - uses: {use('docker/login-action')}
        with:
          registry: ghcr.io
          username: ${{{{ github.actor }}}}
          password: ${{{{ github.token }}}}
      - id: panel
        uses: {re.search(r"uses: (docker/build-push-action@[0-9a-f]+)", draft)[1]}
        with:
          context: .
          platforms: linux/amd64,linux/arm64
          push: true
          provenance: false
          tags: ghcr.io/r-slashslash/awg-router:{sys.argv[1].replace('audit-tmp-', 'audit-')}
      - name: Build the archive
        env:
          PANEL: ghcr.io/r-slashslash/awg-router@${{{{ steps.panel.outputs.digest }}}}
        run: |
          printf 'PANEL_IMAGE=%s\\n' "$PANEL" > "$RUNNER_TEMP/IMAGES"
          git archive --format=tar.gz --prefix=awg-router/ --add-file="$RUNNER_TEMP/IMAGES" -o awg-router.tar.gz HEAD
          sha256sum awg-router.tar.gz > awg-router.tar.gz.sha256
          cat "$RUNNER_TEMP/IMAGES"
      - uses: {use('actions/upload-artifact')}
        with:
          name: archive
          path: awg-router.tar.gz*
          if-no-files-found: error
          retention-days: 5

"""
for n in ("try", "fresh"):
    t = job[n]
    a = "    if: github.event_name != 'release' && needs.draft.outputs.state != 'published'\n"
    assert t.count(a) == 1
    out += re.sub(r"(?m)^  # .*\n", "", t.replace(a, f"    if: contains(github.event.head_commit.message, '{n}:yes;')\n")) + "\n"
out += open("audit/r6e/look.yml", encoding="utf-8").read()
open(".github/workflows/audit-yafix-6e.yml", "w", encoding="utf-8").write(out)

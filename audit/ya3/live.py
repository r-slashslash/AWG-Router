"""Part 3 of the audit: live answers of real sites. python3 audit/ya3/live.py pages redirects dlc"""
import collections
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, ROOT)
from app import domains, lists  # noqa: E402

want = set(sys.argv[1:])


def say(*a):
    print(*a, flush=True)


if "pages" in want:
    say("== a site's own address instead of a list: what the panel would put into the rule")
    for u in ("https://www.netflix.com/", "https://www.youtube.com/", "https://chatgpt.com/", "https://www.instagram.com/", "https://www.facebook.com/", "https://x.com/", "https://telegram.org/", "https://www.spotify.com/",
              "https://www.wikipedia.org/", "https://ru.wikipedia.org/wiki/VPN", "https://www.reddit.com/", "https://claude.ai/", "https://discord.com/", "https://www.twitch.tv/", "https://www.bbc.com/news", "https://habr.com/ru/feed/",
              "https://rutracker.org/", "https://www.digikala.com/", "https://www.bilibili.com/", "https://store.steampowered.com/", "https://openai.com/", "https://www.notion.so/", "https://www.canva.com/",
              "https://github.com/v2fly/domain-list-community/blob/master/data/netflix", "https://github.com/StevenBlack/hosts", "https://gist.github.com/", "https://pastebin.com/"):
        try:
            n, e = lists.fetch_domains({"source": u})
            tld = [x for x in n if "." not in x]
            say(f"{u:75} NO ERROR, {len(n)} entries: {n[:8]} words without a dot: {len(tld)}")
        except Exception as e:  # noqa: BLE001
            say(f"{u:75} error: {str(e)[:140]}")
    say("== the same for address lists")
    for u in ("https://github.com/Loyalsoldier/geoip/blob/release/text/ru.txt", "https://www.cloudflare.com/ips/", "https://core.telegram.org/resources/cidr.txt", "https://bgp.he.net/AS13238"):
        try:
            say(f"{u:75} NO ERROR: {[str(x) for x in lists.fetch_list({'kind': 'url', 'source': u})][:8]}")
        except Exception as e:  # noqa: BLE001
            say(f"{u:75} error: {str(e)[:140]}")
if "redirects" in want:
    say("== the way through an exit (tgreq.py, no mark) against the direct one, links that redirect")
    for u in ("https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/netflix", "https://github.com/v2fly/domain-list-community/raw/master/data/netflix",
              "https://github.com/v2fly/domain-list-community/raw/refs/heads/master/data/netflix", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/direct-list.txt",
              "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data/netflix", "https://oisd.nl/", "https://big.oisd.nl"):
        try:
            d = len(lists._fetch_direct(u)[0])
        except Exception as e:  # noqa: BLE001
            d = str(e)[:60]
        p = subprocess.run([sys.executable, os.path.join(ROOT, "app", "tgreq.py"), "0"], input=json.dumps({"url": u, "method": "GET", "timeout": 30, "limit": 1 << 24}).encode() + b"\n", capture_output=True, timeout=120)
        r = json.loads(p.stdout)
        say(f"{u:105} direct: {d} characters; through an exit: status {r.get('status')}, {len(r.get('body') or '')} characters {r.get('err') or ''}")
if "dlc" in want:
    say("== v2fly's own build against the reading by its rules")
    api = json.load(urllib.request.urlopen("https://api.github.com/repos/v2fly/domain-list-community/releases/latest"))
    tag = api["tag_name"]
    asset = next(a["browser_download_url"] for a in api["assets"] if a["name"].endswith("plain.yml"))
    text = urllib.request.urlopen(asset).read().decode()
    d = tempfile.mkdtemp()
    subprocess.run(["git", "clone", "-q", "--depth", "1", "--branch", tag, "https://github.com/v2fly/domain-list-community", d], check=True)
    official, name = {}, None
    for line in text.splitlines():
        if m := re.match(r"\s*- name: (\S+)", line):
            name = m.group(1).strip('"').lower()
            official[name] = set()
        elif name and (m := re.match(r'\s*- "?(domain|full|regexp|keyword):(.*?)"?$', line)):
            official[name].add((m.group(1), re.sub(r":@.*$", "", m.group(2))))
    say(f"release {tag}: {len(official)} lists")
    orig = lists._fetch
    base = d + "/data/"

    def local(u, **k):
        p = base + u.rsplit("/", 1)[1]
        if not os.path.exists(p):
            raise RuntimeError("HTTP 404")
        return open(p, encoding="utf-8").read()
    lists._fetch = local
    diff, miss = [], collections.Counter()
    t = time.time()
    for n in sorted(official):
        must = {x for k, v in official[n] if k in ("domain", "full") and (x := domains.normalize(v))}
        try:
            got, err = lists.fetch_domains({"source": "https://x.example/data/" + n})
        except lists.ListError as e:
            say(f"  {n}: {str(e)[:100]}; official rules {len(official[n])}")
            continue
        g, w = set(got), set(domains.compact(sorted(must)))
        if g != w:
            diff.append(n)
            say(f"  {n}: official {len(w)}, panel {len(g)}; not taken {sorted(w - g)[:5]}, extra {sorted(g - w)[:5]} {err[:1]}")
        miss[n] = sum(k in ("regexp", "keyword") for k, _ in official[n])
    say(f"compared in {time.time() - t:.0f} s; different: {len(diff)}; with regexp or keyword: {sum(v > 0 for v in miss.values())}")
if "codes" in want:
    say("== country codes people type")
    for cc in ("uk", "gb", "en", "eu", "zz", "ap", "su", "xk", "tr"):
        try:
            say(cc, len(lists.fetch_list({"kind": "country", "source": cc})), "networks")
        except Exception as e:  # noqa: BLE001
            say(cc, "error:", str(e)[:200])

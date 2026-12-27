"""Part 3 of the 1.27.0 audit: the panel's own list code against the real sources, live. python3 audit/ya3/real.py [words]"""
import os
import resource
import sys
import tempfile
import time

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
from app import countries, domains, lists  # noqa: E402

BASE = countries.IPCHECK_URL.rsplit("/", 1)[0] + "/"
GH = "https://raw.githubusercontent.com/"
want = set(sys.argv[1:]) or {"control", "v2fly", "country", "asn", "other"}


def rss():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024


def say(*a):
    print(*a, flush=True)


def one(label, fn):
    t = time.monotonic()
    try:
        r = fn()
    except Exception as e:  # noqa: BLE001
        r = f"ERROR {type(e).__name__}: {str(e)[:160]}"
    say(f"{label:44} {time.monotonic() - t:6.1f} s  peak {rss():4} MB  {r}")


def sites(url):
    n, e = lists.fetch_domains({"source": url})
    return f"{len(n)} sites, first {n[0]}, errors {len(e)} {e[:2]}"


if "control" in want:
    say("== control: a file that exists, one that does not, a page instead of a list")
    one("exists", lambda: sites(countries.IPCHECK_URL))
    one("no such file", lambda: sites(BASE + "no-such-list-ya3"))
    one("page of the same file (blob)", lambda: sites("https://github.com/v2fly/domain-list-community/blob/master/data/category-ip-geo-detect"))
    one("the same through github.com/raw (302)", lambda: sites("https://github.com/v2fly/domain-list-community/raw/master/data/category-ip-geo-detect"))
if "v2fly" in want:
    say("== v2fly with includes")
    for u in ("category-ru", "category-ads-all", "google", "category-games", "meta", "geolocation-!cn", "geolocation-cn", "cn", "category-companies"):
        one(u, lambda u=u: sites(BASE + u))
if "country" in want:
    say("== countries: every code of the hint, every source")
    for cc in lists.COUNTRY_CODES:
        out = []
        for tpl in lists.COUNTRY_SOURCES:
            url = tpl.format(cc=cc)
            try:
                text = lists._fetch(url)
                a, b = lists.parse_cidrs(text, lists.WIDE_MIN), lists.parse_cidrs(text)
                out.append(f"{len(a)}/{a.addresses}" + (f" (wide dropped: {b.addresses - a.addresses})" if b.addresses != a.addresses else ""))
            except Exception as e:  # noqa: BLE001
                out.append(f"ERROR {str(e)[:60]}")
        say(f"{cc}: " + " | ".join(out))
if "asn" in want:
    say("== ASN")
    for a in (13238, 15169, 47541, 8075, 32934, 62041, 64512, 4294967294, 197695):
        one(f"AS{a}", lambda a=a: f"{len(lists._fetch_asn(a))} networks")
        one(f"AS{a} RIPE", lambda a=a: f"{len(lists.parse_cidrs(' '.join(p['prefix'] for p in __import__('json').loads(lists._fetch(lists.RIPESTAT_URL.format(asn=a), lines=False))['data']['prefixes']), 8))} networks")
if "other" in want:
    say("== lists people subscribe to")
    for u in (GH + "felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf", GH + "StevenBlack/hosts/master/hosts",
              "https://easylist.to/easylist/easylist.txt", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
              "https://big.oisd.nl/", "https://small.oisd.nl/domainswild", GH + "hagezi/dns-blocklists/main/adblock/pro.txt",
              GH + "hagezi/dns-blocklists/main/domains/ultimate.txt", GH + "Loyalsoldier/v2ray-rules-dat/release/direct-list.txt",
              "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/proxy-list.txt",
              GH + "Loyalsoldier/clash-rules/release/proxy.txt", GH + "blackmatrix7/ios_rule_script/master/rule/Clash/YouTube/YouTube.yaml",
              GH + "blackmatrix7/ios_rule_script/master/rule/Surge/YouTube/YouTube.list", "https://antifilter.download/list/domains.lst",
              "https://community.antifilter.download/list/domains.lst", GH + "itdoginfo/allow-domains/main/Russia/inside-raw.lst"):
        one(u.split("//")[1][-60:], lambda u=u: sites(u))
    for u in ("https://antifilter.download/list/allyouneed.lst", "https://core.telegram.org/resources/cidr.txt", "https://www.cloudflare.com/ips-v4",
              GH + "Loyalsoldier/geoip/release/text/ru.txt"):
        one(u.split("//")[1][-60:], lambda u=u: f"{len(lists.fetch_list({'kind': 'url', 'source': u}))} networks")

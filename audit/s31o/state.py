"""ВРЕМЕННЫЙ (этап 3.1, «перед передачей»): что проходит пересылаемый пакет — сводка без адресов (адреса прячет вызывающий).
    state.py   — печатает в stdout: цепочки с хуками (таблица, хук, приоритет, правил), всего правил и наборов по таблицам, ip rule,
                 число маршрутов по таблицам, очереди tc и фильтры, интерфейсы (вид, MTU, очередь, разгрузки), sysctl, модули."""
import json
import os
import re
import subprocess


def sh(*a):
    try:
        return subprocess.run(a, capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def nft():
    try:
        d = json.loads(sh("nft", "-j", "list", "ruleset") or "{}").get("nftables", [])
    except ValueError:
        print("nft: unreadable")
        return
    chains, rules, sets, elems = {}, {}, {}, {}
    for x in d:
        if "chain" in x:
            c = x["chain"]
            chains[(c["family"], c["table"], c["name"])] = c
        elif "rule" in x:
            r = x["rule"]
            k = (r["family"], r["table"], r["chain"])
            rules[k] = rules.get(k, 0) + 1
        elif "set" in x or "map" in x:
            s = x.get("set") or x.get("map")
            t = (s["family"], s["table"])
            sets[t] = sets.get(t, 0) + 1
            elems[t] = elems.get(t, 0) + len(s.get("elem") or ())
    print("== base chains (family table chain hook prio: rules)")
    base = sorted((c.get("hook", ""), c.get("prio", 0), k) for k, c in chains.items() if "hook" in c)
    for hook, prio, k in base:
        print(f"  {k[0]} {k[1]} {k[2]} {hook} {prio}: {rules.get(k, 0)}")
    print("== per table: chains, rules, sets, elements")
    tabs = sorted({k[:2] for k in chains})
    for t in tabs:
        n = sum(v for k, v in rules.items() if k[:2] == t)
        print(f"  {t[0]} {t[1]}: chains {sum(1 for k in chains if k[:2] == t)}, rules {n}, sets {sets.get(t, 0)}, elements {elems.get(t, 0)}")


def main():
    nft()
    print("== ip rule")
    for line in sh("ip", "rule", "show").splitlines():
        print("  " + line)
    print("== routes per table")
    cnt = {}
    for line in sh("ip", "-4", "route", "show", "table", "all").splitlines():
        m = re.search(r"\btable (\S+)", line)
        t = m[1] if m else "main"
        cnt[t] = cnt.get(t, 0) + 1
    print("  " + " ".join(f"{k}:{v}" for k, v in sorted(cnt.items())))
    print("== tc qdisc")
    for line in sh("tc", "qdisc", "show").splitlines():
        print("  " + line[:150])
    print("== tc filters (ingress and root) per link")
    links = [x["ifname"] for x in json.loads(sh("ip", "-j", "link", "show") or "[]")]
    for n in links:
        a = sh("tc", "filter", "show", "dev", n, "ingress").count("filter")
        b = sh("tc", "filter", "show", "dev", n).count("filter")
        if a or b:
            print(f"  {n}: ingress {a}, root {b}")
    print("== links (kind mtu qdisc txq gro/gso/tso)")
    for x in json.loads(sh("ip", "-d", "-j", "link", "show") or "[]"):
        n = x["ifname"]
        if n.startswith(("veth", "us", "px")):
            continue
        kind = (x.get("linkinfo") or {}).get("info_kind", "")
        off = ""
        k = sh("ethtool", "-k", n)
        if k:
            off = " ".join(f"{a}={'on' if re.search(rf'^{b}: on', k, re.M) else 'off'}" for a, b in
                           (("gro", "generic-receive-offload"), ("gso", "generic-segmentation-offload"),
                            ("tso", "tcp-segmentation-offload"), ("rxcsum", "rx-checksumming"), ("txcsum", "tx-checksumming")))
        print(f"  {n}: {kind} mtu {x.get('mtu')} qdisc {x.get('qdisc')} txq {x.get('txqlen')} gso_max {x.get('gso_max_size')} {off}")
    print("== sysctl")
    keys = ["net.ipv4.ip_forward", "net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter",
            "net.ipv4.conf.all.src_valid_mark", "net.ipv4.conf.all.accept_local", "net.core.default_qdisc",
            "net.ipv4.tcp_congestion_control", "net.netfilter.nf_conntrack_acct", "net.netfilter.nf_conntrack_timestamp",
            "net.netfilter.nf_conntrack_max", "net.netfilter.nf_conntrack_count", "net.netfilter.nf_conntrack_checksum",
            "net.netfilter.nf_conntrack_tcp_be_liberal", "net.core.netdev_budget", "net.ipv4.ip_early_demux",
            "net.core.busy_poll", "net.ipv4.fib_multipath_hash_policy", "net.core.rps_sock_flow_entries"]
    for k in keys:
        v = sh("sysctl", "-n", k).strip()
        print(f"  {k} = {v}")
    for n in sorted(os.listdir("/proc/sys/net/ipv4/conf")):
        if n.startswith(("veth", "us", "px")):
            continue
        try:
            rp = open(f"/proc/sys/net/ipv4/conf/{n}/rp_filter").read().strip()
            sv = open(f"/proc/sys/net/ipv4/conf/{n}/src_valid_mark").read().strip()
        except OSError:
            continue
        print(f"  conf {n}: rp_filter {rp} src_valid_mark {sv}")
    print("== iptables (rules per table:chain, both backends)")
    for b in ("iptables-legacy-save", "iptables-nft-save"):
        t, c = "", {}
        for line in sh(b).splitlines():
            if line.startswith("*"):
                t = line[1:]
            elif line.startswith("-A "):
                ch = line.split()[1]
                c[f"{t}:{ch}"] = c.get(f"{t}:{ch}", 0) + 1
        print(f"  {b}: " + " ".join(f"{k}={v}" for k, v in sorted(c.items())))
    print("== modules (nf, xt, sch, ifb, wireguard, amneziawg)")
    mods = sorted(line.split()[0] for line in open("/proc/modules")
                  if re.match(r"(nf_|nft_|xt_|sch_|cls_|act_|ifb|wireguard|amneziawg|br_netfilter|ip_tables|iptable_)", line))
    print("  " + " ".join(mods))


if __name__ == "__main__":
    main()

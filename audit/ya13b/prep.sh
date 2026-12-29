#!/usr/bin/env bash
# машина GitHub: код проверки и 1.26.0 — в /w, программы, которых ждут тесты
set -euo pipefail
sudo mkdir -p /w/{src,prev,i,out,cov,plan} && sudo chown -R "$USER" /w
git fetch -q --depth 1 origin ba4ea098a648a04034fa53e6d7535fc0179ae7b1 2d46a6dc04c9820cbcc8c31fcee2d1a99f7bf2b9
git archive ba4ea098a648a04034fa53e6d7535fc0179ae7b1 | tar -x -C /w/src
git archive 2d46a6dc04c9820cbcc8c31fcee2d1a99f7bf2b9 | tar -x -C /w/prev
(sudo apt-get update -qq; sudo apt-get install -y -qq nftables iptables jq >/dev/null) 2>&1 | tail -2
sudo modprobe -a nf_tables nft_ct nft_nat nft_masq nft_redir nft_queue nfnetlink_queue xt_MASQUERADE ifb sch_htb sch_fq_codel act_mirred cls_u32 2>/dev/null || true
nft --version; node --version; python --version; nproc
sudo chown -R root:root /w
sudo env PATH="$PATH" "$(which python)" -m compileall -q /w/src/app /w/src/tests || true

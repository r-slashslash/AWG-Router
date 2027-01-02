#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд: настоящие прокси (основа — audit/s31/proxies.sh ветки audit-tmp-31e) и настоящий движок панели (lab4b.py, сценарий real)
W=/tmp/px; mkdir -p $W; cd $W; HERE="$1"
sudo apt-get update -qq; sudo apt-get install -y -qq dante-server microsocks shadowsocks-libev openssh-server nftables >/dev/null 2>&1
sudo modprobe -a nft_tproxy nft_socket tcp_bbr 2>/dev/null || { sudo apt-get install -y -qq "linux-modules-extra-$(uname -r)" >/dev/null; sudo modprobe -a nft_tproxy nft_socket tcp_bbr; }
gh_dl() { curl -fsSL --retry 5 -o "$2" "https://github.com/$1" || echo "NO $1"; }
gh_dl XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip x.zip && unzip -qo x.zip xray
gh_dl SagerNet/sing-box/releases/download/v1.14.8/sing-box-1.14.8-linux-amd64.tar.gz sb.tgz && tar xzf sb.tgz --strip-components=1
gh_dl heiher/hev-socks5-server/releases/latest/download/hev-socks5-server-linux-x86_64 hev-srv; chmod +x hev-srv
git clone -q --depth 1 https://github.com/3proxy/3proxy 3p && make -s -C 3p -f Makefile.Linux >/dev/null 2>&1
git clone -q --depth 1 https://github.com/go-gost/gost gost-src && (cd gost-src/cmd/gost && CGO_ENABLED=0 go build -o $W/gost . >/dev/null 2>&1)
sudo systemctl stop danted ssh.socket ssh 2>/dev/null; ssh-keygen -q -t ed25519 -N '' -f k; sudo mkdir -p /run/sshd
ls -la xray sing-box hev-srv 3p/bin/3proxy gost | awk '{print $5, $9}'
cd "$HERE"; mkdir -p /tmp/lab; cp audit/ya4b/lab4b.py audit/ya4b/lab2a.py /tmp/lab/
sudo env PATH="$PATH" REAL=$W PYTHONDONTWRITEBYTECODE=1 unshare -n --mount-proc -p -f python3 /tmp/lab/lab4b.py "$HERE" real 2>&1 | cut -c1-1500
for f in $W/*.log; do echo "== $f"; sudo tail -n 3 "$f"; done; exit 0

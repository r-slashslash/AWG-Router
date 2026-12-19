#!/usr/bin/env bash
# ВРЕМЕННЫЙ стенд: понимают ли настоящие прокси рукопожатие одной пачкой (приветствие + логин + запрос, и первые байты клиента)
set -x
W=/tmp/px; mkdir -p $W; cd $W; HERE="$1"
sudo apt-get update -qq; sudo apt-get install -y -qq dante-server microsocks shadowsocks-libev tor openssh-server >/dev/null 2>&1
gh_dl() { curl -fsSL --retry 5 -o "$2" "https://github.com/$1" || echo "NO $1"; }
gh_dl XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip x.zip && unzip -qo x.zip xray
gh_dl SagerNet/sing-box/releases/download/v1.14.8/sing-box-1.14.8-linux-amd64.tar.gz sb.tgz && tar xzf sb.tgz --strip-components=1
gh_dl heiher/hev-socks5-server/releases/latest/download/hev-socks5-server-linux-x86_64 hev-srv; chmod +x hev-srv
git clone -q --depth 1 https://github.com/3proxy/3proxy 3p && make -s -C 3p -f Makefile.Linux >/dev/null 2>&1
git clone -q --depth 1 https://github.com/go-gost/gost gost-src && (cd gost-src/cmd/gost && CGO_ENABLED=0 go build -o $W/gost . >/dev/null 2>&1)
sudo useradd -m pxu; echo 'pxu:pxpass12' | sudo chpasswd
sudo ip netns add site; sudo ip link add px0 type veth peer name px1 netns site
sudo ip addr add 10.77.0.1/30 dev px0; sudo ip link set px0 up; sudo ip route add 198.51.100.0/24 via 10.77.0.2 2>/dev/null || true
for c in "addr add 10.77.0.2/30 dev px1" "link set px1 up" "link set lo up" "addr add 198.51.100.7/32 dev lo" "route add default via 10.77.0.1"; do sudo ip -n site $c; done
sudo ip route replace 198.51.100.0/24 via 10.77.0.2
(cd "$HERE"; sudo env PYTHONDONTWRITEBYTECODE=1 ip netns exec site python3 audit/s31/proxies2.py site >/dev/null 2>&1 &)
cat >d.conf <<C
logoutput: $W/dante.log
internal: 127.0.0.1 port = 2001
external: px0
clientmethod: none
socksmethod: username
user.privileged: root
user.unprivileged: nobody
client pass { from: 0.0.0.0/0 to: 0.0.0.0/0 }
socks pass { from: 0.0.0.0/0 to: 0.0.0.0/0 }
C
sudo danted -D -f $W/d.conf
microsocks -i 127.0.0.1 -p 2002 -u pxu -P pxpass12 >/dev/null 2>&1 &
echo '{"log":{"loglevel":"error"},"inbounds":[{"listen":"127.0.0.1","port":2003,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"pxu","pass":"pxpass12"}],"udp":true}}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]}}]}' >x.json; ./xray run -c x.json >xray.log 2>&1 &
echo '{"log":{"level":"error"},"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":2004,"users":[{"username":"pxu","password":"pxpass12"}]}],"outbounds":[{"type":"direct"}]}' >s.json; ./sing-box run -c s.json >sb.log 2>&1 &
printf 'main:\n  workers: 1\n  port: 2005\n  listen-address: 127.0.0.1\nauth:\n  username: pxu\n  password: pxpass12\n' >h.yml; ./hev-srv h.yml >hev.log 2>&1 &
printf 'users pxu:CL:pxpass12\nauth strong\nallow pxu\nsocks -p2006 -i127.0.0.1\n' >3.cfg; ./3p/bin/3proxy 3.cfg >3p.log 2>&1 &
./gost -L "socks5://pxu:pxpass12@127.0.0.1:2007?udp=true" >gost.log 2>&1 &
ssh-keygen -q -t ed25519 -N '' -f k; sudo mkdir -p /run/sshd; sudo /usr/sbin/sshd -p 2222 -o UsePAM=yes -o StrictModes=no -o AuthorizedKeysFile=$W/k.pub
sleep 1; ssh -i k -p 2222 -o StrictHostKeyChecking=no -N -D 127.0.0.1:2008 "$USER@127.0.0.1" >ssh.log 2>&1 &
ss-server -u -s 127.0.0.1 -p 2101 -k kk -m aes-256-gcm >/dev/null 2>&1 & ss-local -u -s 127.0.0.1 -p 2101 -l 2009 -k kk -m aes-256-gcm >/dev/null 2>&1 &
sleep 4; ss -Hltn | grep -E ':20[0-9][0-9]' | awk '{print $4}' | tr '\n' ' '
cd "$HERE"; sudo env PYTHONDONTWRITEBYTECODE=1 python3 audit/s31/proxies2.py; cd $W
for f in dante.log xray.log sb.log hev.log 3p.log gost.log ssh.log; do echo "== $f"; tail -n 3 $f; done; exit 0

#!/usr/bin/env bash
# Настоящие приложения для apps7.py — в /tmp/apps (машина GitHub).
set -uo pipefail
mkdir -p /tmp/apps && cd /tmp/apps
sudo apt-get update -qq; for x in python3-pyqt5 dante-client python3-libtorrent python3-venv; do sudo apt-get install -y -qq $x >/dev/null 2>&1 || echo "no $x"; done; dpkg -l python3-pyqt5 dante-client python3-libtorrent | grep '^ii' | awk '{print $2,$3}'
python3 -m venv venv && venv/bin/pip -q install 'requests[socks]' 'httpx[socks]' yt-dlp && venv/bin/pip list 2>/dev/null | grep -iE '^(requests|httpx|yt-dlp|pysocks|socksio|urllib3) '
npm init -y >/dev/null 2>&1; npm i --silent socks-proxy-agent >/dev/null 2>&1
get() { # репозиторий, образец имени → файл
  local u; u=$(gh api "repos/$1/releases/latest" --jq ".assets[].browser_download_url" | grep -E "$2" | head -1); echo "$1: ${u##*/}"; curl -fsSL --retry 3 -o "dl-${1##*/}" "$u"; }
get SagerNet/sing-box 'linux-amd64\.tar\.gz$' && tar -xzf dl-sing-box --strip-components=1 --wildcards '*/sing-box'
get XTLS/Xray-core 'Xray-linux-64\.zip$' && unzip -qo dl-Xray-core xray
get MetaCubeX/mihomo 'mihomo-linux-amd64-v[0-9.]+\.gz$' && gzip -dc dl-mihomo >mihomo
get go-gost/gost 'linux_amd64\.tar\.gz$' && tar -xzf dl-gost gost
get xjasonlyu/tun2socks 'tun2socks-linux-amd64\.zip$' && unzip -qo dl-tun2socks && mv tun2socks-linux-amd64 tun2socks
get tun2proxy/tun2proxy 'x86_64-unknown-linux-(gnu|musl)\.zip$' && unzip -qo dl-tun2proxy
chmod +x sing-box xray mihomo gost tun2socks tun2proxy-bin 2>/dev/null
cat >goget.go <<'G'
package main
import ("fmt"; "io"; "net/http"; "net/url"; "os"; "time")
func main() { p, _ := url.Parse(os.Args[1]); c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(p)}}
 r, e := c.Get(os.Args[2]); if e != nil { fmt.Fprintln(os.Stderr, e); os.Exit(1) }; b, _ := io.ReadAll(r.Body); fmt.Print(string(b)) }
G
go build -o goget goget.go
cat >nodeget.mjs <<'G'
import http from 'http'; import { SocksProxyAgent } from 'socks-proxy-agent';
http.get(process.argv[3], { agent: new SocksProxyAgent(process.argv[2]), timeout: 10000 }, r => r.pipe(process.stdout)).on('error', e => { console.error(String(e)); process.exit(1) });
G
cat >qtudp.py <<'G'
import sys
from PyQt5.QtCore import QCoreApplication, QTimer
from PyQt5.QtNetwork import QNetworkProxy, QUdpSocket, QHostAddress
a = QCoreApplication(sys.argv); h, p, u, w, s, sp = sys.argv[1:7]; k = QUdpSocket(); k.setProxy(QNetworkProxy(QNetworkProxy.Socks5Proxy, h, int(p), u, w))
def rd():
    d = k.receiveDatagram(); print("ОТВЕТ ПРИШЁЛ" if bytes(d.data()) == b"hello" else "не то"); a.quit()
k.readyRead.connect(rd)
if not k.bind(QHostAddress.AnyIPv4, 0): print("bind:", k.errorString()); sys.exit()
t = QTimer(); t.timeout.connect(lambda: k.writeDatagram(b"hello", QHostAddress(s), int(sp))); t.start(700)
QTimer.singleShot(5000, lambda: (print("ответа нет:", k.errorString()), a.quit())); a.exec_()
G
cat >lt.py <<'G'
import sys, time, libtorrent as lt
h, p, u, w, s = sys.argv[1:6]
x = lt.session({"proxy_type": lt.proxy_type_t.socks5_pw, "proxy_hostname": h, "proxy_port": int(p), "proxy_username": u, "proxy_password": w, "listen_interfaces": "0.0.0.0:16881", "enable_dht": False, "enable_lsd": False, "enable_upnp": False, "enable_natpmp": False, "alert_mask": 0x7fffffff, "proxy_tracker_connections": True, "proxy_peer_connections": True})
q = lt.parse_magnet_uri("magnet:?xt=urn:btih:" + "ab" * 20 + f"&tr=udp://{s}:53000/announce"); q.save_path = "/tmp"; x.add_torrent(q); out = []
for _ in range(20):
    time.sleep(1); out += [a.message() for a in x.pop_alerts() if a.category() & (lt.alert.category_t.tracker_notification | lt.alert.category_t.error_notification)]
print(" | ".join(dict.fromkeys(out))[-190:])
G
ls -la | awk '{print $5,$9}' | grep -E 'sing-box|xray|mihomo|gost|tun2|goget'

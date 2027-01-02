<p align="center">
  <a href="README.md">English</a> · <a href="README.ru.md">Русский</a> · <b>中文</b> · <a href="README.fa.md">فارسی</a>
</p>

<p align="center">
  <a href="https://github.com/r-slashslash/AWG-Router/releases/latest"><img src="https://img.shields.io/github/v/release/r-slashslash/AWG-Router" alt="Release"></a>
  <a href="https://github.com/r-slashslash/AWG-Router/releases"><img src="https://img.shields.io/github/downloads/r-slashslash/AWG-Router/total" alt="Downloads"></a>
  <a href="https://github.com/r-slashslash/AWG-Router/blob/main/LICENSE"><img src="https://img.shields.io/github/license/r-slashslash/AWG-Router" alt="License: MIT"></a>
  <br>
  <a href="https://github.com/r-slashslash/AWG-Router/actions/workflows/release.yml?query=branch%3Amain+event%3Apush"><img src="https://img.shields.io/github/actions/workflow/status/r-slashslash/AWG-Router/release.yml?branch=main&event=push&label=CI&logo=github" alt="CI: unit and network tests, image build"></a>
  <a href="https://github.com/r-slashslash/AWG-Router/actions/workflows/e2e.yml"><img src="https://github.com/r-slashslash/AWG-Router/actions/workflows/e2e.yml/badge.svg" alt="E2E"></a>
  <br>
  <a href="https://github.com/r-slashslash/AWG-Router/attestations"><img src="https://img.shields.io/badge/provenance-signed-brightgreen" alt="Signed build provenance"></a>
  <a href="https://github.com/r-slashslash/AWG-Router/pkgs/container/awg-router"><img src="https://img.shields.io/badge/docker-ghcr.io-2496ED?logo=docker&logoColor=white" alt="Docker image on ghcr.io"></a>
  <img src="https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen" alt="Dependencies: Python standard library only">
</p>

# AWG Router

**AmneziaWG** 的 Web 管理面板，并附带普通 **WireGuard** 服务器和 **SOCKS5** 代理：用户、隧道设置、级联路由以及为每个客户端单独设置的路由，集中在一个地方管理。

它可以安装自己的 AmneziaWG 服务器——在 Docker 容器中或直接在主机上——也可以接管已在运行的服务器（包括 AmneziaWG 容器 `amnezia-awg2`）及其全部用户。协议最高支持 **AmneziaWG 3.1**。

**快速开始**——在 Ubuntu 或 Debian 服务器上以 root 身份运行（没有 Docker 时安装程序会自动安装）。如果主机商有自己的防火墙（AWS、Oracle、Google Cloud…），请先在其中开放 TCP 80 端口。

```bash
curl -fsSL https://raw.githubusercontent.com/r-slashslash/AWG-Router/main/install.sh | bash
```

安装程序会完成全部配置（包括 Docker Compose），并在结束时显示面板链接和密码。详情见[安装](#安装)。

<p align="center">
  <img src="docs/screenshots/install.gif" alt="一条命令完成安装，然后是面板中的入门步骤：用第二台服务器的配置添加出口、俄罗斯的预设规则、新客户端（同时开启 AmneziaWG）及其二维码" width="860">
</p>

```
客户端 ──AWG──► 本服务器
  ├── RU / CN / IR ─────────► 互联网（本服务器 IP）
  ├── 其他所有流量 ──AWG──► 服务器 #2 ──► 互联网
  └── 客户端「爸爸」──AWG──► 服务器 #3 ──► 互联网
```

<p align="center">
  <img src="docs/screenshots/overview.png" alt="概览：出口、全局规则，以及每个服务器的流量默认去向" width="860">
</p>

## 级联 VPN（双重 VPN / 中转）：国内流量直连，国外流量走境外服务器

AWG Router 让你的 AmneziaWG 服务器成为级联的入口（中转服务器）。客户端只连接它，由服务器决定每个连接从哪里出到互联网：
- 访问中国大陆的网站和服务直接从入口服务器出去，使用国内 IP，不绕路境外；
- 其他所有流量经第二台境外 AmneziaWG 服务器（或 SOCKS5 代理）转发，以它的 IP 访问互联网；
- 出口可以有多个：不同列表走不同服务器，或者给单个客户端单独的出口；
- 分流在服务器上完成，客户端配置保持普通——手机和路由器上无需任何设置；
- 中国 IP 列表自动更新，出口、列表和规则都在面板中配置，不用手写 iptables 和 ipset 脚本；
- 出口断开时流量不会绕过它泄露：按你的选择改为直连、阻断或切换到另一个出口。

备用出口只有在与主出口独立失效时才有用。指向同一台服务器的两个出口其实是一条线路，而不是两条：如果该地址被整体封锁，架在这个地址上的 SOCKS5 代理和直连它的 AmneziaWG 会同时停止工作。

因此备用出口最好放在另一台服务器上——另一个地址、另一家主机商、另一个自治系统。并且尽量不要从有封锁的国家直接访问最终服务器：如果只从境外访问它，它的地址在那里就不会暴露。

详见 [路由原理](#路由原理)。

## 功能

**客户端**
- 添加、重命名、停用和删除客户端。
- 通过二维码、`.conf` 文件或 AmneziaVPN 应用的 `vpn://` 链接连接设备。WireGuard 设备使用二维码或 `.conf` 文件；SOCKS5 客户端得到 Telegram 链接（也有二维码），供其他程序使用的则是服务器、端口、用户名和密码。
- 一个客户端可以有多台设备：使用 AmneziaWG 的手机、使用 WireGuard 的路由器、通过 SOCKS5 代理的 Telegram——最多 32 台，每台有自己的密钥和配置。出口、规则、有效期、限额和个人链接共用，流量合并计算，在列表中只占一行。可以在 **添加客户端** 时一并添加设备，也可以之后在客户端窗口中添加（**管理 → 添加设备**）；在那里还可以把已有客户端变成另一个客户端的设备（**从客户端中选择**），或让设备重新成为独立客户端（**分离**）。
- 不是在面板中创建的客户端同样会显示并可管理。面板无法显示它们的配置，因为私钥只保存在设备上。
- 客户端连不到服务器、而服务器能连到客户端时，由服务器主动连接它：见 [由服务器主动连接客户端](#由服务器主动连接客户端)。
- 停用的客户端以注释形式保留在配置中，其地址不会被他人占用。
- 每个客户端的本月和累计流量，重启后不会清零。在线的 AmneziaWG 或 WireGuard 客户端在列表中还会显示当前速度（下载和上传）。可按名称、地址、流量或活动排序。
- 面板名称旁显示服务器的累计总流量（删除客户端后不会减少）。
- 面板状态栏首先显示面板当前在做什么：**运行中**（绿色）；**正在启动…**、**正在重启 AWG 服务器…**、**正在切换引擎…** 或 **正在更新…**（黄色，包括从服务器控制台启动的更新）；**错误** 或 **无法连接面板**（红色；悬停可查看原因，点击可跳到顶部的消息）；已开启但未运行的服务器会写出名称——**WireGuard 服务器未运行**（红色）；**所有服务器均已关闭**（灰色），然后是服务器的 CPU 和内存占用（悬停可查看平均负载和已用内存）以及在线客户端。
- 如果 AmneziaWG 服务器的接口消失而容器仍在运行（例如内存不足时内核终止了 `amneziawg-go`），面板会自动重启服务器并通过 Telegram 通知你。也可以在 **服务器 → 重启 AWG 服务器** 中手动重启。
- 有效期和流量限额（每月或总计）。到期或用完时客户端会自动停用；每月限额在 1 日 00:00 UTC 清零（面板会显示对应的您当地时间），客户端会重新启用。到期前 3 天和用量达到 90% 时会发出提醒，客户端列表中的 **即将到期** 筛选可显示哪些客户端快到期。
- 速度限制（未设置时关闭）：同一服务器所有客户端合计的上限（AmneziaWG、WireGuard 和 SOCKS5 各有一个）、单个客户端的上限和每个出口的上限，下载和上传分开设置。在合计上限内，速度在正在下载的客户端之间平均分配。连接不会断开，只是网速变慢，负载下延迟也不会升高。
- 个人链接：对方打开链接即可下载配置或扫描二维码（有多台设备时先选择设备），并查看自己的流量和有效期，无需登录面板。客户端创建后链接即已存在，同一个密钥也是该客户端的 Telegram 机器人邀请：他在机器人中看到相同的内容并获取自己的配置，看不到面板的其他内容；还可以选择让机器人提醒他到期时间和限额（**系统 → Telegram 通知**）。两者都在客户端窗口的**连接**中；那里的 **更新链接和邀请** 会同时更换两者。
- 浅色和深色主题，页眉中有日/夜按钮。浏览器标签页显示服务器地址或你为它取的名称（**系统 → 设置 → 服务器名称**）——同时打开多个服务器时很方便。

<p align="center">
  <img src="docs/screenshots/clients.png" alt="客户端：其中一个有三台设备；活动、本月流量、限额和出口" width="860">
</p>

**服务器**
- **一个面板，三个服务器**：AmneziaWG、供只支持 WireGuard 的设备使用的普通 WireGuard，以及供 Telegram 和支持代理设置的程序使用的 SOCKS5 代理。每个服务器都有自己的开关、端口、子网、地址和速度限制，出口、规则和 DNS 则集中在一处。详见 [其他连接方式](#其他连接方式)。
- 全部 AmneziaWG 参数：Jc/Jmin/Jmax、S1–S4、H1–H4、I1–I5、HeaderProtectionKey、ContentPaddingAddition、AWG 3 计时参数、RandomTrailers 和 DisableCookies。
- 为签名数据包 I1–I5 提供现成的伪装：STUN（通话、WebRTC）、QUIC（HTTP/3）、DNS 查询、SIP 以及带有 Apple 真实地址的 icloud.com DNS 响应，并带随机部分，使每次握手都不相同。常见的默认数据包（所有地方都相同，且其中 icloud.com 指向 Yandex 的地址）会被面板自动替换为这个。I1–I5 会被严格检查（只允许所有 AmneziaWG 都支持的标签，并显示数据包大小），还可按客户端单独设置：如果某个客户端的运营商开始封锁，只给它换一种伪装即可。
- 一键生成新的 AWG 3.1 参数。
- 端口、子网、客户端 MTU/keepalive，以及 **服务器入站地址**——写在客户端配置中的地址（IPv4 或 IPv6）。客户端 DNS 由所有服务器共用。
- **服务器地址：入站和出站。** 入站：客户端连接的本服务器的其他 IP 或域名。其中任何一个都可以写入所有客户端的配置，或只写入某个客户端的配置（例如该客户端的主地址被封锁时）。入站地址可以有自己的端口——例如在只放行常用端口的网络中使用 443；主地址也可以，只需把它填入 **附加入站地址**（请在主机商防火墙中为 UDP 放行该端口，服务器自身的防火墙无需设置）。如果由另一台服务器把数据包转发到这里，请勾选 **这是另一台服务器（转发）**：配置中会写入它的地址和端口。出站：本服务器的其他 IPv4 地址（从主机商面板复制；在 AWS 上填写内部的第二个地址）——面板会自动把它们添加到服务器系统中，并检查网站从每个地址看到的是什么。之后出口列表中的每个地址都有自己的 **直连**（**直连 — 198.51.100.7**），经其他服务器的出口也可以从其中一个地址连接（位于主机商内部网络的出口始终经该网络连接）。**路由 → 服务器地址** 显示每个地址及其用途；点击地址即可勾选客户端、规则和出口。如果某个出站地址不可用，经过它的流量会被阻止（不会改从其他地址发出），从它连接的出口会切换到自己的备用出口，并通过 Telegram 通知。面板自身（更新、列表、证书）也可以从选定的地址访问外网（**系统 → 服务器自身从哪个地址访问外网**），该地址不可用时回到系统地址。
- **服务器上的 DNS**（可选）：客户端向服务器查询 DNS，服务器再经由与该客户端流量相同的路径查询设置中的服务器，并带缓存和加密（DoH 或 DoT）。详见 [服务器上的 DNS](#服务器上的-dns)。
- 添加或删除客户端即时生效，不会断开其他人。服务器端参数通过重启接口生效，只需几秒钟。

**路由**
- 出口是来自其他 AmneziaWG 或 WireGuard 服务器（VPN 服务、Cloudflare WARP）的客户端配置或 SOCKS5 代理（`socks5://用户名:密码@地址:端口`）。TCP 和 UDP 都会经过 SOCKS5 出口（UDP 需要代理支持 UDP ASSOCIATE）；HTTP/3（QUIC，UDP 443）只有在出口窗口中勾选「允许 QUIC（HTTP/3）经由代理」时才经过它，否则浏览器直接用 HTTPS 打开网站。出口的 **检查** 按钮会显示代理是否支持 UDP，面板也会每隔几分钟检查一次：不支持 UDP 的代理会在其卡片上注明——请开启服务器上的 DNS，否则经由它的客户端无法解析域名（基于 UDP 的通话和游戏也无法经由这样的代理）。出口故障时，其流量可按你的选择改为直连、阻断或切换到另一个出口。如果出口服务器还有第二个地址，请在出口窗口的 **服务器备用地址** 中填写（AmneziaWG 和 WireGuard 出口）：主地址无响应时，隧道会在几秒内切换到备用地址，已打开的连接不会断开，之后会自动返回。配置中有 `ListenPort` 而没有 `Endpoint` 的出口会等待它的服务器主动连接过来（出口服务器在家里或 NAT 之后，或者只有它能连到本服务器）：面板在本服务器上打开这个 UDP 端口，只有持有该出口密钥的服务器才会得到回应；如果它约三分钟没有连接过来，面板和 Telegram 会提示。如果对方也是本面板，那边有相应的[选项](#由服务器主动连接客户端)。AmneziaWG 出口在停止响应 1–3 分钟后被视为故障，或者在流量无法再经由它通过时：面板每分钟经由出口访问 1.1.1.1、8.8.8.8、77.88.8.8 和 223.5.5.5，连续三次失败后出口即视为故障——只针对用当前配置至少有一次互联网响应过的出口，因此通往没有互联网的办公网络的出口照常工作。一次检查未响应的代理会立即再检查一次：连续两次失败后，其客户端才会转到备用。沉默 3 分钟的出口会换一个新的源端口连接：有些运营商在服务器恢复可达后仍会继续封锁原来的端口。出口故障、由备用接管其客户端时，或出口恢复时，经由另一条路径打开的连接会立即断开，应用会重新连接（备用为 **阻止** 时，连接会等待出口恢复）。
- 每个出口和直连的本月及累计流量，以及每个客户端本月按出口划分的流量。出口可设置每月限额：用完后，到下月 1 日前其流量改为直连、被阻止或切换到另一个出口，由你选择（或仅发送通知）。
- 规则把列表映射到出口。列表可以是国家、自治系统（ASN）、从 URL 获取的列表、你自己的子网或域名，并会自动更新。每条规则都在自己的窗口中设置（**路由** → **+ 添加规则**，或点击规则）：名称、列表（已有列表、国家，或直接在窗口中新建）、域名规则的专用 DNS 以及出口。不再有单独的列表部分：不再出现在任何规则中的列表会随规则一起删除。
- 域名规则可指向任意出口（AmneziaWG、SOCKS5、直连或阻止）：列表中的 `example.com` 同时匹配它的所有子域名，也可以填写整个域名区（`.cn`、`.ru`、`.net`）；也可以粘贴现成列表的链接（普通域名列表、dnsmasq、hosts、Adblock、v2ray）。服务器从 HTTPS、HTTP 或 HTTP/3 连接开头的网站名称（TCP 443 和 80、UDP 443）识别网站。经 SOCKS5 时把名称交给代理，由代理自己解析地址，因此运营商的 DNS 污染不受影响；经 AmneziaWG 和直连时，连接发往设备从自己的 DNS 得到的地址；服务器上的 DNS 会经规则的出口解析这些名称——地址不会被篡改，并且靠近出口。客户端的 DNS 和配置都不变。这类规则在地址规则之前检查。同一所有者的域名（`google.com` 和 `youtube.com`）请放在同一个列表中：浏览器可能通过已与其中一个网站建立的连接打开另一个网站，后者就会按前者的规则走。
- 策略中的规则按「匹配什么 → 去哪里」显示：左边是它的列表（`域名 work (20)`、出口自己的网站按第一个域名显示 `youtube.com +19`、`俄罗斯、中国 +1`、`办公室 (12 个网络)`），然后是出口——宽屏上紧跟在列表之后，手机上位于右边缘；若出口放不下，只显示第一个列表和 `+N`；规则自己的名称以灰色小字显示在上方；已关闭的规则留在原位，显示为灰色并带删除线。
- 出口窗口先选择类型（AmneziaWG 或 SOCKS5）。SOCKS5 有单独的地址、端口、用户名和密码字段（它们组成连接字符串，粘贴的字符串也会自动填入字段）。两种类型的经此出口的路由都在同一窗口设置：网站（域名）、域名列表和网络列表，或全部流量。保存为普通的全局规则；已关闭的规则、规则名称和顺序保持不变。
- **每个服务器都有自己的「默认」。** 开启两三个服务器时，**路由** 中每个服务器各有一行 **默认**：使用 AmneziaWG 的手机可以走一个国家，使用 WireGuard 的路由器走另一个国家。在你修改某个服务器的这一行之前，它与 AmneziaWG 走同一条路。全局规则可以只用于部分服务器的客户端（规则窗口中的 **适用的客户端**）。
- 每个客户端都可以有自己的出口，或在您勾选的出口之间使用自己的负载均衡（客户端窗口中的 **路由 → 负载均衡**），也可以有自己的规则：它们替代全局设置，规则在同一个规则窗口中设置。所有这些规则也集中在 **路由 → 客户端规则** 中，可在那里添加、修改和删除。
- **负载均衡**（可选），代替默认出口：每个客户端分配到所选出口中最空闲的一个；负载按出口的信道带宽（出口窗口中的 **负载均衡用带宽**）或其速度限制计算。只有当信道连续几分钟占用超过一半时才会迁移客户端，已打开的连接不会断开；出口故障时其客户端会立即迁移。重启后，每个客户端都会回到原来的出口。规则和客户端自己的出口照常生效。
- **规则内的负载均衡**：把规则的出口选为 **负载均衡** 并勾选出口，规则的客户端会以同样的方式分配到这些出口。如果一个都不可用，规则的流量会被阻止（或走您选择的路径）。
- **按规则统计流量**：在 **路由** 中每条规则和 **默认** 下方显示其所有客户端本月的下载和上传量；客户端窗口显示该客户端按各条规则的流量（本月和上月）。规则窗口显示本月按该规则用量最多的客户端。
- 规则可以设置 **每月流量限额**，按其所有客户端合计：用完后，到 1 日之前该规则的流量直连、被阻止或转到另一个出口，由您选择（或者只收到通知）。还可以设置 **速度限制**，下载和上传分别设置，同样按其所有客户端合计。客户端自己的规则从通用规则的副本开始，不带这些限制。已经打开的连接在重新连接之前保持开始时的速度限制。
- **路由检测** 可显示到某个 IP 或域名的流量会走哪条路。

<p align="center">
  <img src="docs/screenshots/exits.png" alt="出口：各出口的流量、每月限额、当前速度和速度限制" width="860">
  <img src="docs/screenshots/routing.png" alt="路由：全局规则及其流量、“预设规则”按钮，以及每个服务器的“默认”，其中一个使用负载均衡" width="860">
</p>

**面板**
- 使用为服务器 IP 或你的域名签发的 Let's Encrypt 证书提供 HTTPS，证书自动续期；也可以使用自有证书（例如 certbot 签发的）。如果 80 端口已被 nginx 或 Apache 占用，验证会通过它们进行；DNS 托管在 Cloudflare 的域名也可以通过 Cloudflare 验证，无需 80 端口。
- 也可以设置为只能通过 SSH 隧道访问面板。
- 地址包含随机端口和秘密路径，登录需要密码，并有防暴力破解保护。登录有效期为 4 小时。
- 可选的第二重验证：身份验证器应用（Google Authenticator、Aegis、2FAS…）中的 6 位代码。在 **系统** 选项卡中启用。
- 可选的 Telegram 通知：出口停止或恢复工作或接近限额、服务器出站地址不可用或恢复、AmneziaWG、WireGuard 或 SOCKS5 服务器不可达或重启、服务器内存长时间超过 90% 或 CPU 长时间超过 95%、客户端即将或已经到期、即将或已经用完限额、新客户端首次连接、面板登录、证书无法续期、面板发布新版本；勾选后，每月 1 日还会发送上个月的汇总（服务器、出口和规则）。在 **系统** 选项卡中设置。在屏蔽 Telegram 的地区（俄罗斯、中国、伊朗），机器人可以经由你的某个出口发送消息；如果所选路径不通，机器人会尝试其他路径（**失败时尝试其他路径**，默认开启）：所选为直连时依次尝试你的出口，所选为出口时尝试其他出口，但绝不直连。可用的路径会被保留，所选路径每 10 分钟重试一次；若都不通，消息等待连接恢复。这适用于机器人所做的一切：通知、控制、发给客户端的消息和备份。**启用机器人** 是总开关：关闭后机器人完全不工作。
- 可选的 Telegram 控制：机器人成为遥控器：`/start` 在一条消息中打开菜单——一张图片，显示 VPN 服务器地址、在线出口数、面板版本、客户端数、在线数和累计流量（**刷新** 会重新绘制）——所有操作都在这条消息里进行，用“‹ 菜单”按钮返回。**服务器** 中只有图片和两个按钮：状态，同样是图片（每个服务器——AmneziaWG、WireGuard、SOCKS5——运行、已关闭或故障，及其端口；IPv4 和 IPv6、服务器上的 DNS、运行时间、内存、核心数和负载、在线客户端数、本月流量），以及出口，也是图片——每个出口带编号、彩色圆点、状态和类型（AWG、WG 或 SOCKS），默认出口带 ⭐（下方按钮编号相同；点击可检查该出口，或设为默认——用于某一协议的客户端或全部客户端）；**客户端** 是一个可按协议筛选的完整列表，以 **新建客户端** 按钮开头。此外还有：启用、停用或删除客户端（需确认）、更换其出口、发送其二维码和配置文件（不含客户端名称，与客户端自己收到的相同；有多台设备时由你选择），以及单独成块、带 **复制** 按钮的 `vpn://` 密钥、+30 天或 +10 GB、用 `/add` 新建客户端、检查出口、更换默认出口和恢复负载均衡、查询访问某地址的流量走哪里、备份、面板链接（`/panel`）和更新面板。通知下方也会出现按钮（例如“使用期限已到”下方的“+30 天”）。机器人只听从面板中设置的数字 Chat ID 对应的聊天（@名称以后可能被别人占用）；来自其他聊天的命令不会执行，在私聊中机器人会用该聊天的号码回复。
- 可以直接在面板中更改密码。
- 单文件备份与恢复：面板设置、出口、规则、客户端密钥和全部三个服务器的配置——便于迁移到其他服务器。服务器自己的地址（入站、出站、面板地址）和名称保持为恢复所在服务器上的值：重新安装后，请在恢复之前重新填写它们。每个服务器的端口在此处空闲时取自备份，客户端配置继续可用；若无法使用，面板会在恢复后立即说明——这些客户端需要新的配置。下载的文件可以用密码加密。机器人还可以每天或每周把备份发送到 Telegram，设置密码后备份会被加密。
- 面板会显示自己的版本，在有更新时提示，并可一键更新（或在服务器上运行 `awg-router update`）。只会安装已发布的版本，其归档会按校验和检查。
- 可以把面板安装到手机：**系统 → 安装到手机** 会显示二维码以及如何把面板添加到主屏幕，之后它会像应用一样打开。
- 界面语言：英语、俄语、中文和波斯语。语言跟随浏览器或系统设置，手动选择的语言会被记住。

<p align="center">
  <img src="docs/screenshots/client-connect.png" alt="用二维码连接客户端" width="420">
  <img src="docs/screenshots/server.png" alt="服务器：每个协议一个按钮——AmneziaWG、WireGuard 和 SOCKS5——以及它的设置" width="420">
</p>

<p align="center">
  <img src="docs/screenshots/mobile.png" alt="手机上的面板" width="300">
</p>

## 安装

需要一台 **Ubuntu 20.04+ 或 Debian 11+** 服务器（内核模块需要 22.04+ 或 12+），x86_64 或 arm64；如果没有 `curl`：`apt-get install -y curl`。请以 root 身份运行（如果用其他用户登录，先执行 `sudo -i`）。如果没有 Docker，安装程序会自动安装。

```bash
curl -fsSL https://raw.githubusercontent.com/r-slashslash/AWG-Router/main/install.sh | bash
```

安装程序会把面板下载到 `/opt/awg-router`。它使用英文界面，会问几个问题：

1. **管理什么。**
   - 如果找到不是面板创建的 AmneziaWG 容器，会提供把它的服务器迁入面板自己的容器（密钥、端口和客户端不变，客户端配置继续可用）、按原样管理该容器，或管理主机上单独的 AmneziaWG 服务器。
   - 如果服务器上没有 AmneziaWG，会询问隧道在哪里运行：在 Docker 容器中，或作为 systemd 服务直接在主机上。全新安装后服务器处于关闭状态，它们的端口都未开放：在面板中开启（见 [入门步骤](#入门步骤)）。
2. **如何打开面板。** 通过浏览器 HTTPS 访问，或仅通过 SSH 隧道访问。
3. **引擎**（仅当服务器能使用内核模块时）。按 Enter 选择内核模块（见 [AmneziaWG 引擎](#amneziawg-引擎)）。
4. **面板端口。** 按 Enter 使用随机的空闲 4 位端口。
5. **面板域名**（仅浏览器方式）。按 Enter 则通过 IP 打开面板；域名必须指向本服务器。填写域名后，安装程序还会询问客户端配置中使用哪个地址。

如需无提问安装，请用变量给出答案（列表见 `install.sh` 开头）。安装程序不认识的值，或会停掉此处已在运行的服务器的答案，都会在做出任何更改之前被拒绝。

如果 80 端口已被 nginx 或 Apache 占用，安装程序会显示它可以为 Let's Encrypt 验证添加的小文件，并在添加前征求你的同意（见 [80 端口被网页服务器占用](#80-端口被网页服务器占用)）。

其余全部自动完成：密码、面板镜像和证书。镜像从 GitHub 的镜像仓库（ghcr.io）直接下载现成的，因此服务器无需访问在某些国家被过滤的 Alpine 和 GitHub 源；如果三次下载均失败，镜像会像以前一样在服务器上构建（`AWGR_BUILD=1` 表示始终构建）。最后会显示链接和密码：

```
  AWG Router is ready
  Link:     https://203.0.113.5:4721/3f9a1c2e7b6d/
  Password: Xk3vQ9mT2pLw8ZrA
  Let's Encrypt certificate valid until 2026-11-04 08:15, renews automatically
```

> **防火墙：** 请开放你所开启的每个服务器的端口、TCP **80** 端口（安装时以及续期时 Let's Encrypt 都会通过它验证服务器——IP 证书每隔几天续期一次——请保持开放；其余时间没有程序监听它）和面板端口。AmneziaWG 和 WireGuard 各有一个 **UDP** 端口（面板中 **服务器 → 端口（UDP）**）。SOCKS5 需要它自己的端口（TCP 和 UDP）以及其后的八个端口（UDP）：同一地址（家里、办公室）后面有多个登录名时，每个登录名使用各自的 UDP 端口。如果主机商在控制面板中有自己的防火墙（AWS、Oracle、Google Cloud…），也要在那里开放所有这些端口：没有开放服务器的端口，面板能打开，但它的客户端无法连接。
>
> 安装程序和面板会自动在 ufw 中开放这些端口。如果服务器本身还有防火墙规则（Oracle Cloud 的镜像只放行 SSH），也要在那里开放——在 Oracle 上：在 `/etc/iptables/rules.v4` 的 REJECT 行之前为 80 和面板端口添加 `-A INPUT -p tcp -m state --state NEW -m tcp --dport PORT -j ACCEPT`（主机上的服务器还要为 AmneziaWG 和 WireGuard 端口添加 `-p udp`）；要立即开放，请对每个端口运行 `iptables -I INPUT -p tcp --dport PORT -j ACCEPT`。

### 如果出了问题

- 面板打不开：检查防火墙（见上文）——主机商的和服务器自身的——并运行 `awg-router info` 查看确切链接。
- 浏览器提示证书警告：面板申请证书时 80 端口是关闭的。开放该端口后面板每 30 分钟重试一次，也可以在 **系统 → 证书设置** 中点击 **立即获取证书**。
- 从旧版本（1.19.3 之前）更新时出现「Could not download the latest release (HTTP 504)」而中止：以 root 身份运行一次安装命令（`curl … | bash`）——设置会保留，之后的更新会自动走备用途径。
- 更新失败，VPN 也断了：新版本无法启动时，安装程序会自动恢复原来的版本；但如果安装程序自身恰好在此时被终止（例如服务器内存耗尽），VPN 会保持关闭，以免有人绕过出口。请再次运行 `awg-router update`。
- 日志：`awg-router logs`（按 Ctrl+C 退出）。如果首次安装因错误中止，`awg-router` 命令还不存在：请再次运行安装命令，或查看 `docker logs awg-router` 和 `/opt/awg-router/data/*.log`。
- 客户端无法连接：先确认服务器已开启（**服务器**——全新安装后处于关闭状态），再确认它的端口在主机商的防火墙中也已开放。
- 服务器在俄罗斯，而你刚在国外连上网络：第一分钟内部分新连接可能会卡住，最长约一分钟，之后会自行恢复。数据包在途中丢失，与服务器无关。
- 提交 issue 时请写明版本、服务器模式和日志（去掉密码和密钥）。

### `awg-router` 命令

| 命令 | 作用 |
|---|---|
| `awg-router info` | 显示链接和密码 |
| `awg-router update` | 下载最新版本并更新（保留设置） |
| `awg-router password` | 设置新的随机密码 |
| `awg-router 2fa-off` | 关闭验证器代码登录（手机丢失时） |
| `awg-router restart` | 重启面板 |
| `awg-router logs` | 查看面板日志 |
| `awg-router reconfigure` | 重新选择模式和访问方式；也可以把 AmneziaWG 服务器从容器迁移到主机再迁回，或迁移到面板自己的容器，密钥、端口和客户端保持不变；服务器配置中你自己添加的命令（`PostUp` 等）不会迁移——安装程序会说明它们留在哪里。如果中途中断，请再次运行同一条命令 |
| `awg-router install-kernel` | 编译并加载 AmneziaWG 内核模块（见 [AmneziaWG 引擎](#amneziawg-引擎)） |
| `awg-router uninstall` | 删除面板及其路由规则；会询问是否保留面板安装的 AmneziaWG 服务器（默认保留；其密钥位于 `/opt/awg-router/awg-server`，服务器运行期间不要删除该目录；WireGuard 和 SOCKS5 离开面板无法工作：它们的客户端会断开，密钥、用户名和端口留在该目录中，等待重新安装），然后询问是否一并删除 `/opt/awg-router` 中的面板设置（默认保留，重新安装时会沿用；若其中有保留的服务器的密钥，则不会询问）。对服务器选择「删除」时，其备份副本（迁移留下的备用密钥）也会删除；两个问题都选「删除」时，还会删除安装程序在系统中添加的内容：面板端口的 ufw 规则（TCP 80 和 443 仅在由面板开放且无程序监听时删除）、AmneziaWG 内核模块及 Amnezia 软件源和其开机加载文件（仅当它们在安装面板之前不存在，且服务器上没有其他 AmneziaWG 时）。Docker 保留。Docker 没有响应时不会删除任何内容；如果卸载中途中断，请再次运行同一条命令 |

### 回退到旧版本

以 root 身份运行（在 root shell 中：把变量写在 `sudo` 前面会丢失该变量）：

```bash
AWGR_SRC_URL=https://github.com/r-slashslash/AWG-Router/releases/download/vX.Y.Z/awg-router.tar.gz awg-router update
```

设置、客户端和备份都会保留。在旧版本所需的内容全部下载完成之前，不会有任何更改：下载失败或按下 Ctrl+C 时，面板保持原样。以这种方式指定的本项目发布归档会按其旁边的 `.sha256` 检查（其他地址的归档不检查）。1.25.0 之前的版本会把服务器上的 Docker Compose 和 buildx 更新为 GitHub 上的最新版本，本项目未检查过这些版本；在这种回退之前安装程序会发出警告。旧版本不认识的内容写在你所离开版本的发布说明中「回退」部分。不带该变量运行 `awg-router update` 会重新安装最新版本。如果你在旧版本中恢复了由新版本创建的备份，回到 1.27.0 或更高版本后，请重新开启 SOCKS5（其用户、登录名和密码都还在），并检查 WireGuard 设置：旧版本不认识它们，会将其丢弃。

### 通过 SSH 隧道访问

此模式下面板无法从互联网访问。在电脑或手机（Termux）上运行：

```bash
ssh -N -L PORT:127.0.0.1:PORT root@SERVER_IP
```

保持它运行，然后打开 `http://127.0.0.1:PORT/secret-path/`。运行 `awg-router info` 可获得准确的命令和地址。

## 入门步骤

1. 用安装程序输出的链接和密码登录（`awg-router info` 会再次显示它们）。
2. **服务器。** 开启它：**服务器 → AmneziaWG 服务器已开启 → 保存**。端口和子网已经选好；在开启之前，任何客户端都无法连接。第 5 步的 **添加客户端** 也能开启它：那里已勾选 **开启 AmneziaWG**。
3. **出口。** 在国外的第二台服务器上安装 AmneziaWG——例如用同一条命令安装本面板——同样在那里开启服务器，并创建一个客户端。把它的配置（`.conf` 文件或 `vpn://` 链接）粘贴到这里：**出口 → 添加出口**。不要同时在手机上使用这个客户端。
4. **预设规则。** **路由 → 预设规则 → 应用于中国**（俄罗斯、伊朗）：该国的网站和地址直连，其余经由默认出口。下方的 **阻止 IP 查询网站** 会关闭 ip138.com 之类的网站——应用通过它们看到出口 IP，从而发现 VPN。具体添加哪些规则，见 [服务器上的 DNS](#服务器上的-dns) 中的 **国家规则**。
5. **客户端。** **客户端 → 添加客户端**，然后在 AmneziaVPN 或 AmneziaWG 应用中扫描二维码。对于只支持 WireGuard 的设备，或不用 VPN 的 Telegram，请在那里选择其他协议（见 [其他连接方式](#其他连接方式)）。

<p align="center">
  <img src="docs/screenshots/ready-rules.png" alt="“预设规则”窗口：每个国家一个按钮，另有一个按钮阻止 IP 查询网站" width="620">
</p>

## 证书

- 面板通过 [lego](https://go-acme.github.io/lego/) 为服务器 IP 或面板域名获取 Let's Encrypt 证书，经 80 端口验证，并在不重启的情况下续期。Let's Encrypt 只为 IP 地址签发有效期 6 天的证书（`shortlived` 配置），因此面板大约每 3 天续期一次。
- **系统 → 面板地址**：打开面板所用的 IP 或域名，证书也签发给它；**系统 → 证书设置**：选择 Let's Encrypt 或自有证书。使用自有证书时，填写服务器上证书（完整链）和私钥的路径，例如 certbot 的 `/etc/letsencrypt/live/example.com/fullchain.pem` 和 `privkey.pem`。面板会检查证书是否签发给面板地址、私钥是否匹配；certbot 续期后，面板会在几分钟内加载新证书。
- **通过 Cloudflare**（适用于 DNS 托管在 Cloudflare 的域名）：在同一窗口中选择 **如何验证域名 → 通过 Cloudflare**，并粘贴一个仅对该域名拥有 **Zone → Zone → Read** 和 **Zone → DNS → Edit** 权限的 Cloudflare API 令牌（在 Cloudflare 中：**My Profile → API Tokens → Create Token**）。这样 Let's Encrypt 会检查面板通过 Cloudflare API 添加的 TXT 记录，因此不需要 80 端口和网页服务器。面板在保存前会检查令牌；令牌只保存在此服务器上（`data/tls.json`，仅 root 可读），不包含在备份中，切换回 80 端口时会被删除。这类证书是普通的 90 天证书。这只用于获取证书：该域名在 Cloudflare 中的记录须为 **DNS only**（灰色云朵）——在 Cloudflare 代理之后（橙色云朵，新记录默认如此）无法通过域名打开面板。
- 使用 IPv6 时（**面板地址** 为 IPv6，或 **服务器入站地址** 选择了 IPv6），证书同时签发给服务器的 IPv4 和 IPv6 地址，通过任一地址打开面板都不会出现警告。如果 Let's Encrypt 无法验证第二个地址（例如该地址的 80 端口被关闭），证书只签发给主地址，面板会在一天后再尝试第二个地址。通过 80 端口上的 Web 服务器验证时，证书只签发给主地址。
- 面板地址只用于面板：客户端配置使用 **服务器** 选项卡中的 **服务器入站地址**，改动其中一个不会影响另一个。安装程序也会询问是否在配置中改用面板域名。
- 如果签发失败，面板会使用临时自签名证书运行，浏览器会显示警告。每 30 分钟重试一次。
- 状态位于 **系统** 选项卡，**立即获取证书** 按钮在 **证书设置** 窗口中。

### 80 端口被网页服务器占用

如果服务器上已有 nginx 或 Apache 在运行网站，Let's Encrypt 会通过它们验证面板。安装程序和 **系统 → 设置通过网页服务器验证** 会先显示文件内容，只有在你同意后才添加：
- 主机上或 Docker 中的 nginx（以及 Angie、OpenResty；Docker 中要求配置文件夹从主机挂载）：在你的配置旁添加 `awg-router-acme.conf`（`conf.d`、`sites-enabled`）。主机上的 Apache：站点 `awg-router-acme.conf`。
- 该文件只响应 `/.well-known/acme-challenge/`，且只针对面板地址，内容来自文件夹 `/var/lib/awg-router/acme`：以前通过 `http://<面板地址>/` 打开的内容，将无法再通过普通 HTTP 打开。其他名称、HTTPS 和其他配置文件不变。
- 重新加载前会检查配置（`nginx -t`、`apachectl configtest`），之后面板会通过网页服务器请求一个测试文件。出现任何错误都会删除该文件，网页服务器恢复原先的设置。
- Caddy、其他网页服务器以及配置位于镜像内部的容器：面板会显示需要手动添加的配置块，添加后点击 **检查**。
- **从网页服务器移除** 和 `awg-router uninstall` 会删除该文件。

## 服务器模式

### 容器中的服务器

AmneziaWG 容器——面板自己的容器（`amnezia-awg2`，由安装程序创建）或不是由面板创建的容器。面板按容器自己的格式写入配置：
- 共享 PSK；
- 带客户端名称的 `clientsTable`；
- I1–I5 以注释形式保存。

在面板中添加的客户端，其他管理此容器的工具也能看到，反之亦然。

限制：
- 在面板中更换端口时，容器会以相同的文件和新端口重新创建，VPN 会中断几秒钟。不是在面板中创建的客户端，密钥只保存在设备上：更换后需要在其配置中改为新端口，或在面板中为其创建新客户端。
- 不是由面板创建的 AmneziaWG 容器也不能修改子网：子网写在容器的启动脚本里。
- 如果在面板中修改服务器端参数（S1–S4、H1–H4、头部保护密钥），其他管理此容器的工具不会知道：在它从服务器重新读取参数之前，它新建的客户端将无法连接。
- 不是由面板创建的 AmneziaWG 容器在重启后不会自行启动：面板会关闭它的 Docker 重启策略，并在面板运行后连同自己的规则一起启动它（否则容器会先启动，客户端会有几秒钟直连、绕过出口）。因此面板未运行时，这个服务器在重启后不会启动。**面板停止时 → 全部改为直连**、卸载面板以及回退到 1.26.0 之前的版本，都会恢复容器原来的重启策略。面板自己的容器和主机上的服务器会在 VPN 启动之前就设好面板的规则，并会自行启动。这样的容器崩溃后（包括因内存不足被系统终止的）由面板自行重新启动；用 Docker 命令（`docker stop`）停止的容器，在服务器重启或 Docker 重启之前面板不会启动它。

如果容器由 AWG Router 安装程序创建，其配置保存在主机的 `/opt/awg-router/awg-server/data` 中，重新创建容器后依然保留。

### 主机上的 AmneziaWG

面板会在主机上安装 `awg`、`awg-quick`、`amneziawg-go`（AWG 3.1）和 `awg-quick@awg0` 服务。
- 配置文件位于 `/etc/amnezia/amneziawg/awg0.conf`。
- NAT 和转发规则通过 `PostUp` 设置，因此即使面板停止，VPN 仍可工作。更改子网时，面板会把 NAT 移到新子网。如果主机的全部规则被清空（`nft flush ruleset`、重启 `nftables` 服务），面板会在几秒内恢复自己的规则和这条 NAT。
- 请用 **服务器** 选项卡上的开关停止服务器：用命令（`systemctl stop awg-quick@awg0`）停止的服务器，面板会在几秒内重新启动。
- 配置中的 `SaveConfig = true` 一行（一些教程会添加）在面板写入配置时会被删除：有了它，服务器每次停止时都会重写自己的配置，丢失已停用的客户端和端口更改。

## 其他连接方式

除 AmneziaWG 外，面板还有两个服务器：WireGuard 和 SOCKS5。每个服务器都可以在 **服务器** 选项卡中开启（在顶部选择协议），也可以随它的第一个客户端一起开启：在 **客户端 → 添加客户端** 中选择协议，并保持勾选 **开启 WireGuard** 或 **开启 SOCKS5**。它们的客户端在同一个列表中，使用相同的出口、规则、限额和个人链接。

### WireGuard 服务器

适用于只支持 WireGuard 的设备：路由器、电视、NAS。
- WireGuard 没有伪装，会检测 VPN 的运营商一眼就能识别它。在它被封锁的地方，请继续使用 AmneziaWG。
- 从 1.27.0 之前的版本更新后，它已经开启，使用自己的端口。不需要时请关闭：**服务器 → WireGuard → WireGuard 服务器已开启**。
- 容器模式下它是一个容器（`awg-router-wg`），主机模式下是同名的服务；密钥和客户端保存在 `/opt/awg-router/awg-server/wg`。无论 AmneziaWG 使用哪种引擎，它都运行在 Linux 内核自带的 WireGuard 上；内核没有 WireGuard 时（OpenVZ、LXC），则使用 AmneziaWG 的引擎。

### SOCKS5 代理

供 Telegram 或支持代理设置的程序使用：只有该程序经由服务器，设备上不需要 VPN。
- 默认关闭，更新后也一样。
- 谁可以连接，由 **服务器 → SOCKS5 → 接受连接** 决定：**来自互联网** 和 **来自局域网**（服务器自身的程序、其私有网络中的其他计算机，以及本服务器的 VPN 客户端）；最初两项都已勾选。只保留第二项时，任何人都无法从互联网连接。
- 用户名、密码和所访问网站的地址以明文传输，沿途的运营商可以看到。如果这一点很重要，请让设备通过 AmneziaWG 连接。
- 8 次密码错误会将该地址封锁 10 分钟。重复发送同一个错误密码只算一次：一台被遗忘的设备不会让全家都无法登录。
- Chrome 以及基于它的浏览器不支持用密码登录 SOCKS5 代理，Firefox 需要借助扩展。
- 在基于 `hev-socks5-tunnel` 的程序中，请把 UDP 模式设为 `udp`。`tcp` 模式是该程序自有的，服务器不认识它，通话将无法进行。
- 它在主机商防火墙中需要不止一个端口：见 [安装](#安装) 中的 **防火墙**。
- 两种模式下它都是一个容器（`awg-router-socks`）；用户名和密码保存在 `/opt/awg-router/awg-server/socks`。

### 由服务器主动连接客户端

适用于连不到本服务器、而服务器能连到它的 AmneziaWG 或 WireGuard 客户端：有公网地址的路由器，或另一台 AWG Router，其出口在等待自己的服务器连接过来。请在客户端窗口（**连接**）中勾选 **由服务器主动连接此客户端**，填写客户端的地址和 UDP 端口，并把新的配置交给客户端：其中有要监听的端口（`ListenPort`），没有服务器的地址。在另一台 AWG Router 中，把它粘贴到 **出口 → 添加出口**。

OpenWrt 路由器可以直接导入此配置（**Network → Interfaces → Add new interface**，然后 **Load configuration**），但还需要在路由器上完成两步：
1. 允许从互联网访问配置中的 UDP 端口：添加一条从 `wan` 到路由器自身的防火墙规则。
2. 如果全家的流量都走 VPN，请添加一条经由运营商到本服务器地址的静态路由。没有它就什么都无法工作：路由器会把发给服务器的应答送进隧道本身。通常路由器会按配置中的服务器地址自动添加这条路由，而这里的配置中没有该地址。

## AmneziaWG 引擎

AmneziaWG 可以作为 Linux 内核模块运行，也可以作为 `amneziawg-go` 程序运行。

- **内核模块**（推荐）在内核中加密，占用的系统资源少数倍，速度更高。在客户端多的低配 VPS 上，以及每个数据包都要加密两次（在服务器上和通往出口的隧道中）的级联中尤为明显。模块针对你的内核编译（DKMS），内核更新时会自动重新编译（会同时安装与你的内核类型对应的头文件）。需要 Ubuntu 22.04+ 或 Debian 12+（包括 7.x 内核）、x86_64 或 aarch64，且 VPS 不是 OpenVZ/LXC。
- **amneziawg-go** 可在任何服务器上运行（包括 OpenVZ/LXC），随面板一起提供，但加密会占用相当一部分系统资源。

如何安装模块：
1. 全新安装时，如果服务器适用，安装程序会询问使用哪种引擎；直接回车即选择模块。如需预先指定：`AWGR_ENGINE=kernel` 或 `AWGR_ENGINE=go`。
2. 已安装的面板：点击 **安装模块** 按钮（在顶部通知中或 **服务器 → AmneziaWG 引擎** 中），或在服务器上运行 `sudo awg-router install-kernel`。模块从 Amnezia PPA 编译，检查版本为 3.x（更旧的版本会被删除），并在系统启动时加载（`/etc/modules-load.d/amneziawg.conf`）。之后面板会提示重启 AWG 服务器：服务器会自行改用模块（awg-quick 优先使用内核）。
3. AmneziaWG 出口跟随服务器：同样使用模块，无需任何选择。使用普通 WireGuard 配置的出口不依赖此引擎：它们使用 Linux 内核内置的 WireGuard；服务器内核没有 WireGuard 时（OpenVZ、LXC），则与 AmneziaWG 出口相同。若想让出口固定使用某个引擎而不跟随服务器（例如排查问题时查看 amneziawg-go 日志），请在 `/opt/awg-router/.env` 中设置 `EXIT_ENGINE=go`（WireGuard 出口也一样）或 `EXIT_ENGINE=kernel`，然后运行 `cd /opt/awg-router && docker compose up -d`（`awg-router restart` 不会重新读取 `.env`）。

如果模块出了问题，服务器仍保持可用：
- 模块编译或加载失败——安装程序或按钮会提示，服务器使用 amneziawg-go 运行；
- 内核更新后模块无法加载——服务器会自行以 amneziawg-go 启动，面板会提示（Telegram 中也会）并建议重新安装模块；
- 服务器在等待重启进入新内核，或内核已过时且其头文件已经没有了——**安装模块** 和安装程序会给出要执行的命令（它们自己不会更新或重启任何东西）；
- 服务器重启两次后仍无法在模块上启动——面板会停用模块，将服务器切换到 amneziawg-go 并通知你；**重试** 按钮可恢复模块；
- 模块无法启动通往出口的隧道——AmneziaWG 出口改用 amneziawg-go，直到下次重启服务器。

安装模块时还会设置 `kernel.panic = 10`（如果你没有自己的设置）：内核出错后服务器会自动重启，而不是卡死。**服务器 → AmneziaWG 引擎** 显示服务器使用的引擎和已加载的模块。内核模块可能是以前安装留下的；如果其版本低于 3.x 而服务器使用 AWG 3.1 参数，面板会发出警告（Telegram 中也会）。要手动切换引擎，请使用同一区块中的 **引擎**：选择 amneziawg-go 会在不使用模块的情况下重启 AWG 服务器（模块仍已安装，但不会加载）；选择内核模块会重新加载模块（或先安装）并重启服务器；客户端几秒内重新连接。要彻底删除模块：`apt remove amneziawg-dkms && rm -f /etc/modules-load.d/amneziawg.conf`，然后重启服务器。

## 服务器上的 DNS

在 **服务器 → DNS → 服务器上的 DNS** 中开启，所有协议共用（协议选择上方的那一块）；默认关闭。它类似于 AmneziaDNS，但考虑了级联的情况。

**工作原理。** 面板在 AWG 服务器的网络中运行一个小型 DNS 服务器（`dnsproxy.py`，监听每个服务器隧道地址的 53 端口，例如 `10.8.1.1`）。客户端配置的 `DNS` 行中只有它的地址，写两次：有的客户端应用只在 `DNS` 行有两个地址时才读取它，否则会换成自己的服务器（Cloudflare）。该服务器不自己解析域名，而是把查询转发给「DNS」字段中的服务器——**经由该客户端的主出口**（出口不可用时走其备用路径，与流量相同）。**默认**为**阻止**的客户端，「DNS」字段中的每个服务器都按该客户端的地址规则通往这个服务器本身的路径查询（经出口、直连或从其他地址）；规则引向阻止的服务器不查询，若所有服务器都被阻止，则全部直接从服务器查询。通往某个服务器的出口正在连接或不可用时，其后的服务器不再查询：名称绝不绕过出口。答案按 TTL 缓存，每个出口分开缓存，因此重复的查询不再经过级联。

**所有普通 DNS 查询。** 开启后，客户端发往任何其他 DNS 服务器的普通 DNS 查询（端口 53）也由本服务器应答——1.27.0 之前发放的配置中的第二个 DNS、设备或应用中填写的 DNS 服务器、私有地址：任何普通 DNS 查询都不会绕过出口或以明文发出，之前发放的配置也继续有效。客户端的 DoT 和 DoQ（端口 853）被关闭：「私人 DNS」为 **自动**（Android 的默认设置）的手机于是改用普通 DNS，由本服务器应答；如果在 **私人 DNS** 中填写了服务器名称，开启 VPN 时域名将无法解析——请设为 **自动**。

**浏览器自带的 DoH。** Chrome 在默认的 **自动** 模式下，只要设备的 DNS 服务器中有它已知的服务器（`1.1.1.1`、`8.8.8.8`、`9.9.9.9`……），就会自行改用自己的 DoH——此时这里设置的服务器和路径在 Chrome 中不起作用。因此配置中只有服务器的地址：1.27.0 之前发放的配置（带第二个地址）仍然可用，但要让服务器上的 DNS 在该设备的 Chrome 中生效，请给它新的配置——开启服务器上的 DNS 时，橙色提示会说明这一点。默认开启 DoH 的 Firefox 会先查询 `use-application-dns.net`：服务器上的 DNS 自己回答「没有这个名称」，Firefox 就不开启自己的 DoH。手动开启的 DoH（浏览器的安全 DNS、AdGuard）会直接查询它自己的服务器，路径与客户端流量相同。

**DNS 服务器。** 最多四个条目，按顺序查询：前一个没有响应时才查询下一个。条目可以是数字地址（`1.1.1.1`），也可以是名称：`https://名称/路径`（DoH）和 `tls://名称`（DoT），可以混用。只凭地址无法加密的服务器，以及个人 DNS（NextDNS、自己的 AdGuard DNS 或 Control D 配置）用名称填写，例如 `https://ordns.he.net/dns-query`、`tls://ordns.he.net` 或 `https://freedns.controld.com/p0`。名称对应的地址由面板自行查找并记住；要自己指定，请在末尾加上 `#地址`：`tls://ordns.he.net#74.82.42.42`。字段下方显示每个服务器是否响应以及用时。不使用 **服务器上的 DNS** 时，客户端只会得到数字地址，并且查询不加密，因此此时至少需要一个这样的地址。

**加密。** 发往以数字填写的服务器的查询会加密——设置项 **DNS 查询加密**（带名称的条目按填写的方式查询）：
- **DoH**（默认）——基于 HTTPS 的 DNS，443 端口，使用 HTTP/2 或 HTTP/1.1，由服务器选择。看起来就像普通 HTTPS，最难被屏蔽；
- **DoT**——基于 TLS 的 DNS，853 端口；
- **不加密**——普通 DNS。

开启加密后，入口服务器和出口的运营商都看不到客户端访问了哪些网站，也无法篡改答案：服务器证书会被校验。TLS 连接保持打开，因此不必为每个查询重新握手。以数字填写时支持加密的有 `1.1.1.1`、`1.0.0.1`（Cloudflare）、`8.8.8.8`、`8.8.4.4`（Google）、`9.9.9.9`、`149.112.112.112`（Quad9）、`77.88.8.8`（Yandex）、`94.140.14.14`（AdGuard）、`208.67.222.222`（OpenDNS）、`1.12.12.12`（DNSPod）、`223.5.5.5`（AliDNS）、`185.222.222.222`（DNS.SB）。如果加密通道不可用，不会改用未加密的 DNS：这些客户端的域名将无法解析（发往任何其他 DNS 服务器的查询同样会被转到本服务器），面板会显示「DNS 服务器无响应」。当「直连」路径上的 DNS 服务器没有响应时（在俄罗斯、中国和伊朗，到它们的加密连接经常被切断），「服务器」标签页会显示 **DNS 服务器直连时没有响应**——请在「DNS」字段第一位填写服务器所在国家的 DNS（俄罗斯 `77.88.8.8`，中国 `223.5.5.5`，伊朗 `178.22.122.100` 并选择 **不加密**——它不支持加密）；保存时面板会检查它能否以所选加密方式响应。一个慢的网站或一个丢失的数据包不会让这行提示出现：面板会先在后台检查 DNS 服务器（服务器有响应时只需不到一秒），它们应答的第一个名称就会让提示消失。经由出口的路径不会出现这行提示。（1.27.0 之前为此有 **「直连」的备用 DNS** 设置；它已被移除，见更新日志。）

**级联的陷阱。** 位于入口服务器上、直接从那里查询互联网的解析器（AmneziaDNS 就是这样）得到的是从入口国家看到的答案。CDN 根据解析器的地址判断客户端位置，返回靠近入口服务器的节点，而流量却经由另一个国家的出口发出：网站和视频打开很慢，检查地区的服务可能拒绝访问。AmneziaDNS 会加密查询，因此运营商无法篡改答案，但可以屏蔽加密连接本身。

在这里，查询走与客户端流量相同的路径，因此经由其他服务器上网的客户端得到的是适合其所在国家的答案。主路径为「直连」的客户端，其查询像 AmneziaDNS 那样直接从入口服务器发出。这对他们是正确的：他们的流量也从那里发出，而加密保护查询不被运营商查看。

**域名规则中的名称。** 域名规则列表中的名称经由该规则的出口解析（与流量一样带有其备用出口），而不是经由客户端的主出口：得到的地址靠近连接实际经过的出口，运营商也无法篡改。「直连」规则的查询直接从服务器发出，「阻止」规则的查询走客户端的常规路径。

限制：
- 客户端的出口正在连接或不可用、且其备用为「阻止」时，它的名称无法解析（拒绝）：查询绝不绕过出口。域名规则的出口被阻止期间，该规则中的名称也是如此；
- IPv6 地址查询（AAAA）得到「无记录」：隧道只承载 IPv4，应用会直接改用 IPv4；
- 按地址的规则（例如「国内网络直连」）不影响 DNS：这类网站的名称同样经由客户端的主出口解析，CDN 可能为它们返回境外节点（对「阻止」的客户端，它们只决定通往 DNS 服务器本身的路径）；
- 该服务器只转发查询，自己不校验 DNSSEC——由「DNS」字段中的服务器校验；
- 「DNS」字段中填写自己的 AdGuard Home 时：它默认对每个地址每秒最多回答 20 个查询（DNS 设置中的 **Rate limit**），而面板的所有查询都来自同一地址：客户端较多的服务器请调高该值或设为 0；
- 面板重启、更新或停止期间，域名无法解析——选择 **面板停止时 → 全部改为直连** 时也一样：流量直连，但无法按域名打开网站。`awg-router uninstall` 保留服务器后，客户端配置中的 DNS 地址不再响应：请在其中写入其他 DNS；
- 在“主机上的 AWG”模式下，如果防火墙只用 nftables（例如 firewalld），请允许客户端接口（`awg0`、`awgw0`、`awgs0`）上 53 端口（UDP 和 TCP）的入站流量；使用 iptables 或 ufw 时面板会自动处理。

**域名规则的专用 DNS。** 域名规则可以有自己的 DNS 服务器（一到两个：IPv4 为普通 DNS，`https://…/dns-query` 为 DoH，`h3://…/dns-query` 为仅通过 HTTP/3 的 DoH（走 UDP，运营商可能单独阻断——第二个地址请填 `https://`；Google、Cloudflare 和阿里云支持，AdGuard 并非在所有网络中都应答，Quad9 和 Yandex 不支持），`tls://…` 为 DoT，**路由 → 规则 → 这些网站的专用 DNS**）：其列表中的名称向它查询——与规则中的网站走同一路径，严格按所写的方式——其余名称仍向常规服务器查询。例如，中国网站（列表中的 `.cn` 以及中国网站域名列表）直连并向阿里 DNS（`223.5.5.5`）查询，俄罗斯网站向 Yandex（`77.88.8.8`）查询，其余经由出口通过 DoH 向 `1.1.1.1` 查询。本地 DNS 只会知道本地网站。只有域名列表能做到这一点：地址列表无法选择 DNS 服务器，因为地址要等 DNS 回答后才知道。**国家规则**（用于级联，即其余流量经由出口时）由 **路由 → 预设规则** 添加：一个包含该国域的域名列表（`.cn`、`.中国`、`.中國`；`.ru`、`.su`、`.рф`；`.ir`、`.ایران`），使用该国的 DNS（中国 `223.5.5.5, 223.6.6.6`，俄罗斯 `77.88.8.8, 77.88.8.1`，伊朗 `178.22.122.100, 185.51.200.2`），以及一个匹配该国地址的国家列表，两者都选 **直连**。它们排在你的规则之后，因此你为某个 `.cn` 网站单独设置的规则会先生效；之后添加的规则请自行移到它们上面。服务器上的 DNS 会随之开启（之前发放的配置继续有效）。它们是普通的全局规则，对所有服务器的客户端生效，可以像其他规则一样修改和删除。新安装不带任何规则。**阻止 IP 查询网站** 是另一条规则，排在最前，使用 v2fly 列表 `category-ip-geo-detect`（约 1700 个网站，其中包括 dadata.ru），并像其他列表一样更新。服务器上的 DNS 自身的地址不能作为规则的专用 DNS：那样不起任何作用。

**最佳用法。**
1. 保留 **DoH** 加密，并在「DNS」字段中填写支持它的服务器，例如 `1.1.1.1, 8.8.8.8`。本地运营商的服务器不合适：对它们的查询反正都会经由出口，而且它们通常不支持加密。
2. 当大多数客户端的主路径经由出口时再开启。
3. 开启后不需要新的配置。关闭后，请给客户端新的配置（二维码或文件）：开启期间发放的配置中的第一个 DNS 将不再响应。
4. 此时不需要单独的 AmneziaDNS；如果已安装，面板不会动它。

## 路由原理

面板运行在独立容器中（`network_mode: host`、`pid: host`、`privileged`），通过 `nsenter` 进入规则所在的网络命名空间：主机模式下就是主机本身；容器模式下（自 1.27.0 起）是路由容器 `awg-router-net`。各服务器的容器（`amnezia-awg2`、`awg-router-wg`、`awg-router-socks`）通过 Docker 内部网络（`awgr-link`）把客户端的每个数据包交给路由容器，自己只保留服务器和一个守卫：没有路由容器，客户端的流量无处可去。主机模式下，AmneziaWG 和 WireGuard 是主机自身的服务（`awg0`、`awgw0`），SOCKS5 容器则通过自己的接口（`awgs0`）与主机相连。
- 每个出口都有自己的路由表。AmneziaWG 或 WireGuard 出口是隧道 `awgrN`（WireGuard 出口使用内核自带的 WireGuard）；由出口服务器主动连接过来的出口，其隧道在服务器本机上监听自己的 UDP 端口，两种模式都是如此。经 SOCKS5 出口的连接由面板自己的程序（`socksout.py`，所有此类出口共用一个）在服务器上接收，再经代理转发；发往该出口的数据包没有其他路径可以离开服务器。
- 域名规则：有这类规则的客户端的 TCP 80/443 会被重定向到服务器网络中的处理程序（`sniproxy.py`）。它读取网站名称（SNI 或 Host）；匹配时通过 SOCKS5 代理按名称连接，AmneziaWG 出口和直连则带着该出口的标记连到原地址；否则带着客户端策略的标记连到原地址，由通常的地址规则选择路径（output 钩子中的 nftables `type route` 链）。数据在内核中转发（`splice`），不经过 Python 复制。这类客户端的 HTTP/3（QUIC，UDP 443）：这类客户端新连接的最初几个数据包进入内核队列（NFQUEUE）；处理程序从 QUIC Initial 数据包中读取名称（v1 和 v2，被拆到多个数据包中的 ClientHello 会重新拼合），并给数据包打上出口标记（AmneziaWG 出口、直连），或对「阻止」以及未勾选「允许 QUIC（HTTP/3）经由代理」的 SOCKS5 拒绝（浏览器改用 HTTPS，代理在那里拿到名称）；勾选后 QUIC 经由代理的 UDP ASSOCIATE 传输；不在列表中的网站按通常规则走；该决定记入 conntrack，用于连接的其余数据包。100 毫秒内没有拼合的 ClientHello 会被拒绝。开启服务器上的 DNS 后，域名规则中的名称经规则的出口解析。面板每秒检查一次处理程序，它退出或卡住时会重启它；处理程序不工作期间，面板会移除重定向，只按地址规则走——或者勾选 **路由 → 域名规则不工作时，阻止其客户端的全部流量** 后，这类客户端在它恢复前全部被阻止。面板本身不运行时（已停止、正在重启或更新，或服务器刚启动而面板还没启动），这类客户端的 TCP 80/443 和 QUIC 会被拒绝，因此域名规则中的网站绝不会按地址规则走。
- 客户端数据包由 `ip awgr` 表中的 nftables 规则打标记。
- 出口服务器上的隧道地址通过 SNAT 替换，不会与你的客户端冲突。
- 出站地址：**直连 — 地址** 有自己的标记和路由表（`default via <网关> src <地址>`）。在主机上，面板把地址添加到连接互联网的接口（标签 `<接口>:awgr`），并把发送方地址换成它（`snat`，在普通 masquerade 之前）；在容器模式下，每个地址是一个带 `com.docker.network.host_ipv4` 的 Docker 网络，连接到路由容器，路由容器中按标记的路由指向它。`c_forward` 和 `postrouting` 中的防护会丢弃将从错误接口或错误地址离开的带标记数据包，因此出问题的地址绝不会让流量从主地址泄漏出去。从某个地址连接的出口也带有该标记（AmneziaWG 隧道的 `FwMark`、与 SOCKS5 代理连接的 `SO_MARK`）。手动更改出口时，面板只关闭路径发生变化的连接（`ctflush.py`，通过 netlink 操作 conntrack；域名处理程序自己关闭它的连接）；出口故障、其客户端改走另一条路径（备用出口、负载均衡的其他出口）时，或出口恢复时也是如此——依据每个连接被替换成的地址来判断。负载均衡因负载而迁移客户端时不会关闭任何连接。
- 如果隧道消失，其路由表中会保留 `unreachable` 路由，流量不会绕过出口泄漏。
- 面板停止、重启或更新期间，经出口的流量会被阻止，有域名规则的客户端也打不开网站（这样这些规则中的网站不会绕过其出口）；**系统 → 设置 → 面板停止时 → 全部改为直连** 会让所有流量改从本服务器的 IP 发出（绕过出口）；开启 **服务器上的 DNS** 时，在面板运行之前仍无法按域名打开网站。例外：容器模式下，如果服务器内核不支持 macvlan（OpenVZ、精简内核），重启后在面板运行之前客户端无法连接。
- 刚启动的出口（面板启动或更新、AWG 服务器重启、修改了出口）最多有 30 秒时间响应，在此期间其客户端被阻止，而不是改走备用；通常一秒内就会响应。以前备用为「直连」时，每次面板启动后其客户端约有 10 秒直接上网。
- 按规则统计流量：策略链给每个连接打上带有其规则编号的 conntrack 标签（`ct label`），单独的表（`awgr_racct`）按客户端和规则统计字节数；域名规则的处理程序自己统计它的连接。规则的速度限制是每条规则每个方向一个 nftables `limit`：超出部分在数据包到达服务器的地方（来自客户端和来自互联网）被丢弃，发送方看到的是普通丢包，TCP 随之降速。在 GitHub 的测试机上，这使转发所用的 CPU 时间增加了 2–7%。
- 负载均衡把每个客户端固定到一个出口，每个连接在 conntrack 中记住自己的出口（`ct mark`），因此迁移客户端时只有它的新连接走新出口。速度限制使用 `tc` HTB 队列。每个服务器的客户端有自己的队列，因此一个服务器的限制不会拖慢另一个服务器的客户端：容器模式下是路由容器连接上每个服务器各一个分支，主机模式下是该服务器的接口（`awg0`、`awgw0`、`awgs0`）。AmneziaWG 和 WireGuard 出口的限制在 `awgrN` 上；入站流量通过 `ifb` 设备限制。SOCKS5 出口的限制由其程序执行。

所有已应用的内容都可在 **系统** 选项卡的 **当前生效的配置** 中查看。

## 安全

面板实际上拥有服务器的 root 权限。
- 密码长且随机，地址包含随机端口和秘密路径。
- 同一 IP 输错 8 次密码后，登录会被封禁 10 分钟。如果面板前面有你自己的反向代理（nginx 等），所有访问者都来自代理的地址，任何人输错 8 次密码就会封禁所有人的登录，包括你自己；请直接打开面板或通过 SSH 隧道访问。
- 最安全的方式是只允许通过 SSH 隧道访问。
- 在许多用户共用一个地址的移动网络中，经由服务器 SOCKS5 代理的通话（UDP）：同一网络中的某人如果故意向代理端口大量发包，可能会抢占通话的开头——通话无法接通，而他的数据包会以该用户的身份发出。SOCKS5 没有任何可用来区分两者的信息；VPN 客户端不受影响。
- 出口以及在面板中创建的客户端的私钥保存在 `/opt/awg-router/data/state.json` 中，权限为 600；SOCKS5 客户端的用户名和密码保存在 `/opt/awg-router/awg-server/socks`，该目录只有 root 能打开。
- Telegram 控制只认聊天而不认人：如果该聊天是群组，任何成员都能控制面板；在频道中，任何订阅者都能点击通知下方的按钮。请使用与机器人的私聊。
- 客户端无法访问云平台的服务地址：`169.254.169.254`（服务器数据，在 AWS 上还有云账户的密钥）及整个 link-local 网段，`100.100.100.200`（阿里云的同类地址），以及 `168.63.129.16`（Azure：服务器的证书和受保护的设置）。
- 客户端无法通过内部地址访问服务器上的 Docker 容器：端口未发布的服务对他们同样不开放。已发布的端口和 AmneziaDNS 照常工作。如果你通过 VPN 访问自己的容器，请勾选 **服务器 → 客户端可以访问本服务器的 Docker 容器**。
- 服务器的私有网络（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`——例如主机商的内部网络）无论规则如何都从服务器本身访问，选择 **阻止** 时也一样；包含这些网络的规则对它们不起作用。
- 客户端的个人链接和机器人邀请会把该客户端的配置交给任何打开它们的人：只发给本人。客户端窗口中的 **更新链接和邀请** 会让旧的失效。
- 备份中包含各服务器和所有客户端的私钥，以及 SOCKS5 客户端的用户名和密码。请为下载的备份和发送到 Telegram 的备份设置密码。
- 从 1.19.1 起，镜像和归档由 GitHub Actions 构建，带有签名的构建证明，镜像另有 SBOM（组件清单）。下载内容可用 `gh attestation verify oci://ghcr.io/r-slashslash/awg-router:<version> -R r-slashslash/AWG-Router`（镜像）或 `gh attestation verify awg-router.tar.gz -R r-slashslash/AWG-Router`（归档）验证。

## 限制

- 隧道内以及通过 SOCKS5 代理目前仅支持 IPv4。客户端可通过 IPv4 或 IPv6 连接服务器，面板也可通过两者打开。出站地址仅支持 IPv4。
- 经 SOCKS5 出口只能传输 TCP 和 UDP：`ping` 不通。如果路由器用 ping 检查 VPN（Keenetic 的 Ping Check、OpenWrt 的 mwan3），请在路由器中改用 TCP 检查，否则它会认为 VPN 已断开。
- 面板从选定的出站地址下载列表和更新并获取证书，但 Docker 镜像从系统地址下载，通过 Cloudflare 验证域名时 lego 的 DNS 查询也从系统地址发出。
- 域名规则能看到 HTTPS、HTTP 和 HTTP/3（TCP 443 和 80、UDP 443），浏览器隐藏名称时（Encrypted Client Hello）看不到网站，这类连接按地址规则走。内核没有数据包队列（`nfnetlink_queue`，部分 OpenVZ/LXC 服务器上没有）时，有域名规则的客户端对所有网站关闭 HTTP/3，与 1.21.0 之前相同。在“主机上的 AWG”模式下，如果防火墙只用 nftables（例如 firewalld），请允许客户端接口（`awg0`、`awgw0`、`awgs0`）上 TCP 10443 端口的入站流量；使用 iptables 或 ufw 时面板会自动处理。
- 容器模式下经 IPv6 的出口需要 Docker 启用 IPv6：容器网络默认没有 IPv6，面板会直接说明原因，而不只是显示“无连接”。在 `/etc/docker/daemon.json` 中加入 `"ipv6": true, "fixed-cidr-v6": "fd5a:3c71:9e20::/64", "ip6tables": true`（保留文件中已有的设置；Docker 27 之前的版本还需要 `"experimental": true`），然后运行 `systemctl restart docker`——这会重启所有容器。也可以为出口改用 IPv4 地址或带 A 记录的域名。不想重启 Docker：用 `awg-router reconfigure` 把 AmneziaWG 服务器迁移到主机上（密钥、端口和客户端不变，客户端配置继续可用）——在主机上，出口使用主机自身的网络，包括 IPv6。
- 国家列表基于注册数据生成。针对特定服务，ASN 列表更准确。
- 按规则统计流量以及规则的每月限额和速度限制需要内核支持连接标签（`ct label`；部分 OpenVZ/LXC 服务器没有）。没有时面板会提示不统计按规则的流量；其他功能照常工作。
- 运行在非特权 LXC 容器（Proxmox 等）中的 Docker 无法加载带国家列表的面板规则：内核一次最多接受宿主机的 `net.core.wmem_max`（默认 212992 字节，俄罗斯列表需要约 2 MB）。面板会在页头提示；请在运行 LXC 的宿主机上执行 `sysctl -w net.core.wmem_max=16777216`，并把 `net.core.wmem_max=16777216` 写入 `/etc/sysctl.d/`，使其在重启后仍然生效。
- 负载均衡（默认的和规则内的）只按负载在出口之间迁移客户端：它看不出某个网站不喜欢某个出口的地址（例如 Google 在那里总是要求“我不是机器人”验证）。请用单独的规则让这类网站只走一个出口。
- 限制客户端上传和出口下载需要内核的 `ifb` 模块。安装程序会自动安装（云服务器内核使用 `linux-modules-extra` 软件包）；如果该内核没有这样的软件包，面板会提示，其他限制照常生效。

## 开发

```bash
python3 -m unittest discover tests                                     # 配置、nftables、参数
sudo PYTHONPATH=<pyroute2>:. python3 tests/netns_e2e.py                 # 网络命名空间中的路由
sudo PATH=<awg,amneziawg-go>:$PATH PYTHONPATH=<pyroute2>:. python3 tests/awg_real_e2e.py
                                                                        # 真实的 AWG 隧道 客户端 ↔ 服务器
sudo PYTHONPATH=<pyroute2>:. python3 tests/domains_socks_e2e.py
                                                                        # SOCKS5 出口和域名规则
DRY_RUN=1 PANEL_PASSWORD=demo DATA_DIR=./demo python3 -m app.main       # 无需服务器的演示模式
```

面板本身只依赖 Python 标准库。Docker 镜像额外包含 `amneziawg-go`、`amneziawg-tools`、`wireguard-tools` 和 `lego`。

## 致谢

### 帮助过项目的人

他们发现问题、逐行分析并提出解决方案；这个面板的许多功能都源自他们。

<table>
<tr>
<td align="center" valign="top" width="33%"><a href="https://github.com/Neborya"><img src="https://github.com/Neborya.png?size=128" width="72" alt=""><br><b>Neborya</b></a><br>🐛 💡<br><sub>Debian 13 上的 Compose 软件包 <a href="https://github.com/r-slashslash/AWG-Router/issues/1">#1</a>、按出口统计流量 <a href="https://github.com/r-slashslash/AWG-Router/issues/2">#2</a>、经由出口发送 Telegram <a href="https://github.com/r-slashslash/AWG-Router/issues/3">#3</a>、与 Web 服务器共用 80 端口 <a href="https://github.com/r-slashslash/AWG-Router/issues/4">#4</a>、配置中的客户端名称 <a href="https://github.com/r-slashslash/AWG-Router/issues/7">#7</a>, 从新端口恢复的出口 <a href="https://github.com/r-slashslash/AWG-Router/issues/76">#76</a></sub></td>
<td align="center" valign="top" width="33%"><a href="https://github.com/koo-pub"><img src="https://github.com/koo-pub.png?size=128" width="72" alt=""><br><b>koo-pub</b></a><br>🐛 💻 🔍<br><sub>在 Android 版 AmneziaWG 中可稳定扫描的二维码 <a href="https://github.com/r-slashslash/AWG-Router/issues/5">#5</a>、客户端配置中的面板域名 <a href="https://github.com/r-slashslash/AWG-Router/issues/22">#22</a> <a href="https://github.com/r-slashslash/AWG-Router/pull/23">#23</a></sub></td>
<td align="center" valign="top" width="33%"><a href="https://github.com/LCF30"><img src="https://github.com/LCF30.png?size=128" width="72" alt=""><br><b>LCF30</b></a><br>🐛 💻 🔍<br><sub>Endpoint 使用域名的出口 <a href="https://github.com/r-slashslash/AWG-Router/issues/6">#6</a>、面向俄罗斯、中国和伊朗的现成镜像 <a href="https://github.com/r-slashslash/AWG-Router/issues/8">#8</a>、SOCKS5 出口健康检查 <a href="https://github.com/r-slashslash/AWG-Router/issues/9">#9</a>、不依赖故障出口的 Telegram 通知 <a href="https://github.com/r-slashslash/AWG-Router/issues/10">#10</a>、github.com 无法下载时通过 GitHub API 下载版本 <a href="https://github.com/r-slashslash/AWG-Router/pull/13">#13</a></sub></td>
</tr>
<tr>
<td align="center" valign="top" width="33%"><a href="https://github.com/alexeyvolodin"><img src="https://github.com/alexeyvolodin.png?size=128" width="72" alt=""><br><b>alexeyvolodin</b></a><br>💻 🔍<br><sub>域名规则在内核中转发 <a href="https://github.com/r-slashslash/AWG-Router/pull/19">#19</a>、安装程序检查端口是否被占用 <a href="https://github.com/r-slashslash/AWG-Router/pull/17">#17</a></sub></td>
<td align="center" valign="top" width="33%"><a href="https://github.com/paris19891"><img src="https://github.com/paris19891.png?size=128" width="72" alt=""><br><b>paris19891</b></a><br>🐛 💡 🔍<br><sub>容器模式下的 IPv6 出口和面板地址 <a href="https://github.com/r-slashslash/AWG-Router/issues/20">#20</a>、内核模块引擎 <a href="https://github.com/r-slashslash/AWG-Router/issues/24">#24</a>、服务器迁移和卸载 <a href="https://github.com/r-slashslash/AWG-Router/issues/25">#25</a>、子网字段 <a href="https://github.com/r-slashslash/AWG-Router/issues/26">#26</a>、在主机服务器上重新安装 <a href="https://github.com/r-slashslash/AWG-Router/issues/27">#27</a>、日/夜按钮 <a href="https://github.com/r-slashslash/AWG-Router/issues/38">#38</a></sub></td>
<td align="center" valign="top" width="33%"><a href="https://github.com/xiaomiiraqly-alt"><img src="https://github.com/xiaomiiraqly-alt.png?size=128" width="72" alt=""><br><b>xiaomiiraqly-alt</b></a><br>🐛 🔍<br><sub>通过 80 端口上的 Web 服务器进行 Let's Encrypt 验证 <a href="https://github.com/r-slashslash/AWG-Router/issues/21">#21</a></sub></td>
</tr>
<tr>
<td align="center" valign="top" width="33%"><a href="https://github.com/MacSergey"><img src="https://github.com/MacSergey.png?size=128" width="72" alt=""><br><b>MacSergey</b></a><br>💡<br><sub>客户端配置中的多个服务器地址 <a href="https://github.com/r-slashslash/AWG-Router/issues/37">#37</a>、浏览器标签页中的服务器名称 <a href="https://github.com/r-slashslash/AWG-Router/issues/38">#38</a>、多台设备共用一套规则 <a href="https://github.com/r-slashslash/AWG-Router/discussions/92">#92</a>、客户端自己的负载均衡 <a href="https://github.com/r-slashslash/AWG-Router/discussions/93">#93</a></sub></td>
<td align="center" valign="top" width="33%"><a href="https://github.com/Alex4003"><img src="https://github.com/Alex4003.png?size=128" width="72" alt=""><br><b>Alex4003</b></a><br>💡<br><sub>规则内的负载均衡 <a href="https://github.com/r-slashslash/AWG-Router/issues/53">#53</a>, 按规则统计流量 <a href="https://github.com/r-slashslash/AWG-Router/issues/54">#54</a></sub></td>
<td align="center" valign="top" width="33%"><a href="https://github.com/zabit-z"><img src="https://github.com/zabit-z.png?size=128" width="72" alt=""><br><b>zabit-z</b></a><br>💡<br><sub>通过 Cloudflare DNS 获取 Let's Encrypt 证书 <a href="https://github.com/r-slashslash/AWG-Router/pull/51">#51</a></sub></td>
</tr>
<tr>
<td align="center" valign="top" width="33%"><a href="https://github.com/damirqa-work"><img src="https://github.com/damirqa-work.png?size=128" width="72" alt=""><br><b>damirqa-work</b></a><br>🐛<br><sub>安装程序错误中说明 Docker Compose 未能安装的原因 <a href="https://github.com/r-slashslash/AWG-Router/issues/57">#57</a></sub></td>
<td align="center" valign="top" width="33%"><a href="https://github.com/OhSirius"><img src="https://github.com/OhSirius.png?size=128" width="72" alt=""><br><b>OhSirius</b></a><br>💻<br><sub>机器人「状态」屏幕上的处理器核心数和负载 <a href="https://github.com/r-slashslash/AWG-Router/pull/72">#72</a>，在机器人中更换客户端的出口 <a href="https://github.com/r-slashslash/AWG-Router/pull/77">#77</a></sub></td>
<td align="center" valign="top" width="33%"><a href="https://github.com/aarpro"><img src="https://github.com/aarpro.png?size=128" width="72" alt=""><br><b>aarpro</b></a><br>💡<br><sub>按信道带宽进行负载均衡，仅在信道拥挤时才迁移客户端 <a href="https://github.com/r-slashslash/AWG-Router/issues/89">#89</a>，按名称填写加密 DNS 服务器 <a href="https://github.com/r-slashslash/AWG-Router/issues/96">#96</a>，一个客户端多台设备 <a href="https://github.com/r-slashslash/AWG-Router/issues/88">#88</a></sub></td>
</tr>
<tr>
<td align="center" valign="top" width="33%"><a href="https://github.com/Dimon41248"><img src="https://github.com/Dimon41248.png?size=128" width="72" alt=""><br><b>Dimon41248</b></a><br>🐛<br><sub>默认为「阻止」的客户端也能使用服务器上的 DNS <a href="https://github.com/r-slashslash/AWG-Router/issues/65">#65</a></sub></td>
<td align="center" valign="top" width="33%"><a href="https://github.com/variatto"><img src="https://github.com/variatto.png?size=128" width="72" alt=""><br><b>variatto</b></a><br>💡<br><sub>AmneziaWG 旁边的普通 WireGuard <a href="https://github.com/r-slashslash/AWG-Router/issues/67">#67</a></sub></td>
<td align="center" valign="top" width="33%"><a href="https://github.com/koctakoff"><img src="https://github.com/koctakoff.png?size=128" width="72" alt=""><br><b>koctakoff</b></a><br>💡<br><sub>托管商内网中的出口和服务器备用地址 <a href="https://github.com/r-slashslash/AWG-Router/discussions/70">#70</a></sub></td>
</tr>
<tr>
<td align="center" valign="top" width="33%"><a href="https://github.com/hehmonke"><img src="https://github.com/hehmonke.png?size=128" width="72" alt=""><br><b>hehmonke</b></a><br>💻<br><sub>反向出口：出口服务器主动连接本服务器 <a href="https://github.com/r-slashslash/AWG-Router/pull/71">#71</a></sub></td>
<td align="center" valign="top" width="33%"><a href="https://github.com/LeoYako"><img src="https://github.com/LeoYako.png?size=128" width="72" alt=""><br><b>LeoYako</b></a><br>🐛<br><sub>从新端口恢复的出口 <a href="https://github.com/r-slashslash/AWG-Router/issues/75">#75</a></sub></td>
<td align="center" valign="top" width="33%"><a href="https://github.com/tsrman"><img src="https://github.com/tsrman.png?size=128" width="72" alt=""><br><b>tsrman</b></a><br>💡<br><sub>入站地址自己的端口 <a href="https://github.com/r-slashslash/AWG-Router/issues/58">#58</a></sub></td>
</tr>
<tr>
<td align="center" valign="top" width="33%"><a href="https://github.com/TrlaL"><img src="https://github.com/TrlaL.png?size=128" width="72" alt=""><br><b>TrlaL</b></a><br>💡<br><sub>不再跳动的客户端列表，以及两个速度都带单位 <a href="https://github.com/r-slashslash/AWG-Router/issues/95">#95</a></sub></td>
</tr>
</table>

🐛 发现并分析问题 · 💡 想法 · 💻 代码 · 🔍 在真实服务器上测试

### 项目

- [AmneziaWG](https://github.com/amnezia-vpn) — 协议、`amneziawg-go` 和 `amneziawg-tools`
- [lego](https://github.com/go-acme/lego) — Let's Encrypt 客户端
- [ipverse](https://github.com/ipverse) — 国家和 ASN 的 IP 列表
- [QR Code Generator](https://github.com/kazuhikoarase/qrcode-generator)，作者 Kazuhiko Arase（MIT）
- 字体 [Golos Text](https://github.com/googlefonts/golos-text), [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono), [Vazirmatn](https://github.com/rastikerdar/vazirmatn)（SIL Open Font License 1.1）

## 许可证

[MIT](LICENSE)

import re
p='app/static/i18n.js'; s=open(p,encoding='utf-8').read()
I="\u2066"; J="\u2069"
def rep(key,new):
    global s
    ms=list(re.finditer(r'("%s":\s*)"((?:[^"\\]|\\.)*)"'%re.escape(key),s)); assert len(ms)==4,(key,len(ms))
    for m,v in reversed(list(zip(ms,new))):
        if v is not None: s=s[:m.start()]+m.group(1)+'"'+v+'"'+s[m.end():]
rep("sy.update_confirm_keep",[
 "Обновление до {version} займёт около минуты. На несколько секунд связь прервётся, трафик через выходы блокируется («{setting}»).",
 "Updating to {version} takes about a minute. For a few seconds the connection drops, traffic through exits is blocked (“{setting}”).",
 "更新到 {version} 约需一分钟。连接会中断几秒，期间经由出口的流量会被阻止（「{setting}」）。",
 "به‌روزرسانی به {version} حدود یک دقیقه طول می‌کشد. ارتباط چند ثانیه قطع می‌شود و ترافیک خروجی‌ها مسدود است («{setting}»)."])
rep("sy.update_confirm_restore",[
 "Обновление до {version} займёт около минуты. На несколько секунд трафик через выходы пойдёт напрямую с этого сервера («{setting}»).",
 "Updating to {version} takes about a minute. For a few seconds traffic through exits goes direct from this server (“{setting}”).",
 "更新到 {version} 约需一分钟。有几秒钟经由出口的流量会从本服务器直连（「{setting}」）。",
 "به‌روزرسانی به {version} حدود یک دقیقه طول می‌کشد. چند ثانیه ترافیک خروجی‌ها مستقیم از این سرور می‌رود («{setting}»)."])
rep("sy.update_confirm_restore_dns",[
 "Обновление до {version} займёт около минуты. На несколько секунд трафик — напрямую («{setting}»), сайты не открываются («DNS на сервере»).",
 "Updating to {version} takes about a minute. For a few seconds traffic is direct (“{setting}”), sites don't open (“DNS on the server”).",
 "更新到 {version} 约需一分钟。有几秒钟流量直连（「{setting}」），网站打不开（「服务器上的 DNS」）。",
 "به‌روزرسانی به {version} حدود یک دقیقه طول می‌کشد. چند ثانیه ترافیک مستقیم می‌رود («{setting}») و سایت‌ها باز نمی‌شوند («DNS روی سرور»)."])
rep("ls.domains_hint",[None,
 "A domain covers its subdomains, a zone (.com, .net) every site in it; ports 80 and 443. A link — a list: plain, dnsmasq, hosts, Adblock, v2ray.",
 "域名包含子域名，域名区（.net、.cn）包含其中所有网站；限端口 80 和 443。链接指向列表：普通、dnsmasq、hosts、Adblock、v2ray。",None])
open(p,'w',encoding='utf-8').write(s)

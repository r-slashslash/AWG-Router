# Architecture

A short map of how AWG Router works, for people who want to read or change the code.
Details live in the code and in the docstrings (written in Russian); numbers live in constants,
mostly in `app/config.py`.

## The big picture

```
browser / Telegram bot
        │
   panel (app/panel.py, app/api/*, app/web.py)  ──  state.json, traffic.json, tls.json  (./data)
        │
   engine (app/engine/*)  ──►  AWG server  (container, host or demo "Target")
        │                         exits: AmneziaWG and WireGuard tunnels awgrN, SOCKS5 proxies (socksout.py)
        ├─ nftables / ip rule / tc      (routing, accounting, speed limits)
        ├─ sniproxy.py                  (domain rules; quic.py, nfqueue.py — HTTP/3 by name)
        └─ dnsproxy.py                  (optional DNS on the server)
```

The panel is a single Python process that uses only the standard library, including its own small
HTTP framework (`app/web.py`). It runs in a privileged container with the host network and PID
namespace. In container mode it enters with `nsenter` the network of the router container `awg-router-net`, where the
rules, exits, DNS on the server and speed limits live (1.27.0), and the servers' containers only for their guard and the
server itself; in host mode all of it is on the host.

## Where the code lives

| Part | Files |
|---|---|
| Start | `app/main.py` (`python3 -m app.main`) |
| Shared objects: state, engine, HTTPS, notifications, the web app | `app/panel.py` |
| API by topic | `app/api/`: `auth` (login, sessions, 2FA, `same_origin`), `clients` (clients, limits, masking, the client's page `/s/…`), `exits`, `routing` (rules, lists, route check), `addrs` (the windows of Routing → Server addresses, 1.25.0), `server` (AWG server, engine, HTTPS, updates), `state` (`/api/state`, settings), `backup`, `telegram` (settings and bot control) |
| Server addresses (1.25.0) | `app/srcaddr.py` (the "Direct — address" value in memory, on disk and in backups, every place an exit is chosen), `app/engine/addrs.py` (adding, checking and removing addresses, Docker networks), `app/srcnet.py` (the panel's own connections from a chosen address), `app/ctflush.py` (closing connections whose path changed); an incoming address's own ports and answers from the address that was called (1.27.0) — `app/inaddr.py` (the record `settings.in_ports`, the host's table `inet awgr_in`), `app/engine/inports.py` (the part of the pass that keeps it) |
| Input checks, one per kind of thing | `app/checks.py`; the server's client settings in `users.py` (one check for every protocol's fields, `ServerManager._section_patch`) |
| Settings per protocol (1.27.0) | `app/protos.py`: the protocols (AmneziaWG, WireGuard, SOCKS5 — one line each in `PROTOS`), where each one's settings live (AmneziaWG's right in `settings`, the others in `settings.<protocol>`), their switch and defaults (a new install switches all three off by a record — `store.NEW_INSTALL`, the file the installer writes where the panel has no settings yet), the one-time copy of AmneziaWG's settings to WireGuard on an update |
| A client of several devices (1.27.0, stage 3.2) | `app/groups.py`: whose key it is (`of`, `rec`, `limit`), putting a client together and taking it apart, its traffic (`usage`), and its form on disk and in backups for 1.26.0 (`to_disk`, `from_disk`: every device is a client with a copy of the rules); the servers' files — `ServerManager.add_devices`, `join`, `detach`, `sync_devices` in `users.py` |
| One exit and one speed limit for all of a client's devices, a client's own load balancing (1.27.0, stage 3.2) | `RoutesMixin._people` in `app/engine/routes.py` (load balancing leads clients, not devices; `data/balance.json` is kept by device keys), `app/clbal.py` (a client's own balancing: its fields and its form for 1.26.0), `app/shaping.py` (one queue for the devices of one protocol), `app/engine/split.py` (a limit shared once a second by queues of different protocols), `app/tcread.py` (one queue's counters straight from the kernel) |
| Servers that are off and their clients (1.27.0, stage 3.2) | A switched-off WireGuard or SOCKS5 server is its files (`Engine._off_server`, `Target.off`; AmneziaWG — `system.AwgOff`): its clients are in the list, marked `srv_off`, get configs, are renamed, deleted and expire. Whatever decides about traffic goes over `Engine.led` — everyone but them. "Turn … on" together with a client — `turn_on` in the request, `ServerManager.with_on` (the server first, then the client the usual way; not started — off again and no client) |
| Engine (`Engine`, one class in parts) | `app/engine/`: `__init__` (the pass, loops, events), `tunnels` (exits' tunnels, health, traffic, quotas), `sox` (the program of SOCKS5 exits: its settings and ports, start and watch, cutting connections whose path changed), `roads` (an exit's road: which network and source port its tunnel takes to its server, changed on the go; the connections an exit that stopped or came back leaves on the other way), `spare` (the spare address of an exit's server: the road moves to it and back without a restart), `routes` (routing decisions, nftables, ip rule), `sni` (domain rules, QUIC by name), `dns` (DNS on the server), `server` (AWG server, kernel module, rules "before the panel"), `addrs` (server addresses), `speed` (`tc`), `split` (a client's limit between protocols), `share` (a rule's limit between the kernel and the program of SOCKS5 exits), `diag` (exit check, route check), `common` |
| SOCKS5 exits of our own (1.27.0, stage 3.1) | `app/socksout.py` (one process for every such exit: TCP and UDP of clients to the proxies, speed limits, counters, its control socket), `app/engine/sox.py` (the engine's side), `nftgen.sox_chains` (the way in: an exit's mark → `local default dev lo` → tproxy to the exit's port), `app/tcpmem.py` (one ceiling of kernel TCP memory for all its connections; the domain handler and the SOCKS5 input have their own), `app/engine/share.py` with `app/nftread.py` (one speed limit of a rule whose exits are of both kinds, split once a second; counters and connection labels straight from the kernel, without `nft`) |
| Reverse exits (1.27.0, stage 3.1; PR #71) | `app/revexit.py` (side A — an exit whose config has `ListenPort` and no `Endpoint`, so its server calls in: its port in the one port check, the INPUT rule on the host — the tunnel's socket is in the host's network in both modes — how the previous release sees it, what leaves with the panel), `revexit.dial_back` with `engine/tunnels.py` (the tunnel knocks where its server last called from, `data/rexit-seen.json`); side B — the server calls a client of its own: `st["dial"]`, `ServerManager.sync_dials` (`Endpoint` and `PersistentKeepalive = 25` in the server's config without a restart), `Engine.name_ip` (a name looked up again every minute), `PUT /api/dial/<key>`; the tick in the client window and in New client — `dialFields` in `js/devices.js` |
| Interface | `app/static/js/`, loaded in the order of `index.html`: `core.js` first (helpers, API, state, header, windows), `addrs.js` (server addresses: Direct — address in exit choices, the Server fields and Routing → Server addresses), a file per tab (`overview`, `clients` — the list and the client window, `devices` — New client, a client's devices, From clients (1.27.0; whose key it is — `people()` in `core.js`), `routing` — rules and the rule window with its lists, also used for a client's own rules, `clientrules` — the Client rules section of Routing (1.24.0), `exits`, `server`, `system`, and `settings` — the System tab's Telegram, password and backup sections); a window over a window (the rule window over the client window) is the second `dialog`, `#modal2`, `start.js` last; texts in `i18n.js`; the light or dark theme — `theme.js` in `<head>` (also on the client's page) |

## The AWG server ("Target")

`app/system.py` describes where the AmneziaWG server lives, as a `Target`:

- `ContainerTarget` — the AmneziaWG server in a Docker container (`amnezia-awg2`: the panel's own or one it didn't
  make; older ones are named `amnezia-awg`), layout `/opt/amnezia/awg/`;
- `HostTarget` — AmneziaWG installed on the host (`awg-quick@awg0`);
- `DemoTarget` — a fake server for `DRY_RUN=1` and for UI work.

Since 1.27.0 (stage 2.1) the target of the engine is the *routing network*: in container mode it is
`RouterTarget` — the panel's router container `awg-router-net` (`app/routernet.py`, started by
`awg-server/router.sh` from the one image — the panel's, since stage 2.5) with the rules, exits, DNS on the server, the domain handler,
`tc`, accounting and the outgoing address networks. The AmneziaWG container is its input (`RouterTarget.server`): the
server, its port and a small guard (`routernet.guard_ruleset`) that lets clients' traffic only to the router. They are
connected by the internal macvlan Docker network `awgr-link` with fixed addresses; the router takes its *ready address*
only after its rules, and the input sends clients only there. The network is the panel's by its label (`awg-router=link`,
`routernet.link_ours`, `link_mine` in the installer), not by its name: another one of this name is never joined or removed. When
Docker refuses to join the AmneziaWG input to it, the pass goes on for the other servers (`RouterTarget.link_refused`). Where the kernel has no macvlan (OpenVZ, LXC:
`routernet.macvlan_ok`) the panel lays the link itself (`routernet.ensure_veth`, every pass): a bridge in the router with
its address (`ensure_bridge`) and a veth pair from every input to it (its port `awlp<input>` in the bridge, its end in the
input with the input's fixed address), so the router keeps one link interface whatever the number of inputs; Docker
doesn't remember it, so after a reboot clients wait for the panel. The kind and the subnet are kept in `data/link.json`. The engine's target is refreshed every pass in container mode: the input or the link may change while
the router stays. On the host and in the demo the target is its own server (`Target.server` is the target itself). Code
that works on the server uses `system.server_of(t)`. One image for everything (stage 2.5): the installer downloads (or
builds) the panel image only and tags it `awg-router-net` for the router and the WireGuard input and `amnezia-awg2` for the
panel's own AmneziaWG container; the image has no entrypoint, health check or volume of its own, and every container made
from it names its entrypoint (`routernet.router_body`, `wginput.create_body`, `socksbox.create_body`, the installer's
`run_server_container`). The installer sets up the link and the router (`app/linkup.py`) and, going back below 1.27.0, to host mode
or uninstalling, takes them away again with the panel stopped (`app/leave.py`, `routernet.dismantle`). A new install
(stage 2.5) leaves every server off: the installer writes `data/new-install.json` before any image or container, and the
panel's first state writes the switches from it (`Store.new_install_off`); switched-off WireGuard and SOCKS5 still get
their port and subnet at once (`Engine._off_files`).

The second input (1.27.0, stage 2.2) is the plain WireGuard server `awg-router-wg` (`app/wginput.py`): the
panel itself makes and keeps it — its config and guard file in `<install folder>/awg-server/wg` first, then the
container from the same image (`AWGR_PROTO=wg`), joined to the link at its fixed address, then started. The pass
attaches it to the router target (`RouterTarget.wg`, a `system.WgTarget`) and the subnet of its clients from the config
on disk (`RouterTarget.wg_net`); `system.input_nets(t)` gives the subnets and link addresses of all inputs to the
router's rules, routes and the host table, and `system.server_of(t, "wg")` gives the WireGuard server. Clients are on
the server they are written on (`ServerManager._owner`), the list carries `proto`. In host mode the same server (the same
folder) runs as the host service `awg-router-wg` (`wginput.unit_text`, `system.WgHostTarget`); the host is the router, so
the panel's rules look at both client interfaces (`system.client_ifaces`: `awg0` and `awgw0`; `nftgen.generate` takes a
list), and the service is started only after rules with `awgw0` are applied (`Engine._wg_host_up`).

The third input (1.27.0, stage 2.4) is the SOCKS5 proxy `awg-router-socks` (`app/socksbox.py`), off by
default: a container from the panel image whose start (`app/socksstart.py`) puts its guard first and then runs the program
(`app/socksinput.py`) as its own user. Its users are not behind an interface: the program binds every connection and name
lookup of a user to that user's own address in the input's subnet, so the router knows each of them like a VPN client
(`RouterTarget.socks`, `socks_net`, `socks_files`; `system.input_nets(t)`, `system.server_of(t, "socks")`). The proxy's
port is opened by the panel in the host's network and handed to the program only after its guard and the router's rules
(`Engine._sync_socks_port`). Its users are clients like any other (`POST /api/users` with `"proto": "socks"`): rows of the
panel's file `socks.conf`, found by their id on their server (`ServerManager._owner`, `_proto_server`); a change reaches the
program at once (`SocksTarget.sync` → `socksbox.apply_users`: its settings file and a reload that cuts only that user), and
every pass checks by the file's digest in the program's `stats` that the file on disk is the one in force. Who is connected the
program tells itself (`seen`; `Engine.socks_seen`, the `live` of such a client): there is no handshake to read. A rollback below
1.27.0, an uninstall, a switch to host mode and an update whose new panel didn't start remove its container first, running or
stopped (`socksbox.remove` in `routernet.dismantle`, `app.leave`, `app.uninstall`; the installer's `socks_down` and `has_1270`):
without the router its open port would lead nowhere. Its users, port and subnet stay in its folder, so going forward again makes
the same input. In host mode the host is its router: the same container without any Docker network, joined to the host by a
"cable" — a veth pair the panel lays (`socksbox.ensure_cable`; the host end `awgs0` is one more client interface of the host's
rules — `system.client_ifaces`, `client_groups` — with the host's address in it for DNS on the server and the domain handler,
`HostTarget.socks_lay`), its subnet's forwarding and NAT on the host (`socksbox.hooks_on`, like a host server's PostUp), its
guard only into the cable; all of it only after rules with `awgs0` (`Engine._socks_host_up`), the port after that. Switched
off, a rollback, an uninstall and a switch of mode take the cable and the forwarding away first (`socksbox.host_down`).
"Accept connections" (from the internet, from the local network) has two layers: the program checks the real source address,
and the host's firewall around the port (`socksbox.fw_sync`: the table `inet awgr_sport` drops what isn't accepted, the INPUT
rules marked `awgr-socks-<port>-…` open the port ahead of ufw's refusal of everything else, but after the server's own bans by
address — `_fw_spot`) — put before the port is handed (`Engine._socks_fw`), never for a port another program holds, and taken
away with the input (`fw_drop`, the installer's `socks_down`). Next to the port the panel hands up to eight more UDP ports
(`Engine._socks_reserve`, `socksbox.reserve`) under the same firewall: a datagram has no login on it, so every login of one client
address gets a UDP port of its own (`socksinput.Server._port_for`); a VPN server that needs one of them gets it (`give_way`).
Its fields — port, subnet (renumbering its users), addresses,
speed, "Accept connections" — are set through `PUT /api/server` with `"socks"` (`ServerManager.update_socks`) and drawn on
the Server tab by a set of their own (`js/server.js`: `viewServer` with `socks`, `socksAccept`, `socksKv`); a backup carries its
users in a section of their own (`server_socks`, `api/backup.socks_section`, `clean_socks_files`).

Peers are changed with `awg syncconf`. Port, S1–S4, H1–H4 and HeaderProtectionKey need an
interface restart; a new port of a server in a container re-creates the container (Docker publishes the port
when it is created): `Target.change_port` → `system.recreate_with_port`, with the old container brought back
if the new one doesn't come up. A change or an update of the panel's own container cut off midway leaves the
server stopped under another name; `system.recover_renamed` (from `discover`) brings it back with its old config
(`data/port-change.json`) — and so a move of an app container's server into ours cut off midway (`<name>-app-<time>`, only
with that mark: a move that succeeded leaves one too, and it stays stopped; the
app's container back behind the gate, or ours made and not started yet started; the installer keeps ours in the app's
AmneziaDNS network on every making of it — `dns_nets_all`, `data/dns-nets`, `heal_dns_nets`), and so a move of the container's server to
the host cut off before the server there is in service (`_cut_move_name`: the name is in the second line of the installer's
`data/mode-from`; the container is stopped under its own name or set aside as `<name>-moved-<time>`) — when the service on
the host is already enabled (`_served_by_host`), no container is started and the next run of the installer finishes the move.
In host mode a server asked for by `AWG_INIT_PORT` is made once in the life of an install (`data/init-server`: `want <port>`
from the installer, `made <port>` from the panel, `system.init_port`): a server that is gone later is never replaced by a new
empty one. A disabled client is kept in the config as a commented block marked
`#awgr:disabled`, so its address stays taken.

The server's interface comes from `awg-quick`, which takes the AmneziaWG kernel module when it is loaded
and `amneziawg-go` otherwise; the panel shows which one runs and warns when a module older than 3.x meets
an AWG 3.1 config. AmneziaWG exits follow the server's engine (`EXIT_ENGINE=go` in `.env` can
pin them to `amneziawg-go`; `kernel` there doesn't keep them on a module that fails or isn't 3.x); any failure on the module moves them back to `amneziawg-go` until the server restarts. An exit whose config is plain WireGuard
(`awgconf.UpstreamConf.plain`: every line of it is one `wg` knows) runs on the kernel's own WireGuard, set up and asked
with `wg`, and has nothing to do with that engine: it doesn't wait for the AmneziaWG server and stays up while the engine
is switched. The panel asks the kernel once per target with a probe interface (`TunnelsMixin.wg_kernel`); where there is no
WireGuard, and with `EXIT_ENGINE=go`, such an exit runs as an AmneziaWG one without masking. If the server's interface disappears while its target is
still there (for example, the kernel killed `amneziawg-go` when memory ran out), the engine restarts the
server with growing pauses. On the host the server works only on the port of its config (`HostTarget.own_port`): `amneziawg-go`
whose port is taken sometimes comes up on a random one. While another program holds the port, the panel says so once, tries
once a minute and starts the server as soon as the port is free.

The kernel module is the recommended engine. The installer asks for it on a new install (`kernel_fit`), and
the panel offers it (`api.server.engine_offer`) with a button that runs `install.sh --install-kernel` on the host
(`app/kernelmod.py`; its own state is `data/engine.json`, not part of backups). Whatever goes wrong, the
server ends up on `amneziawg-go`: a failed build changes nothing; a module lost after a kernel update is
reported (`Engine._watch_module`); a server that doesn't come up on a loaded module after `KERNEL_GIVE_UP`
restarts gets the module blocked and unloaded (`Engine._drop_module`, `kernelmod.block`), because awg-quick
falls back to `amneziawg-go` only when no module is loaded (a taken port is not the module's fault and doesn't count). The same block is how a manual choice of
`amneziawg-go` works (`Engine.switch_engine`): stop the server, block and unload the module, start the server;
choosing the module again lifts the block and restarts it (or installs the module first).

Until the panel has read its clients once since its start, it changes no rules (`Engine._listed`): the ones that stand stay,
and with an empty list everybody would go by the Default. On a new target (the container restarted, so its network is empty) a pass puts in the rule set before it
starts any tunnel, with every exit that has no tunnel yet treated as down (`Engine._hold_rules`); the usual
apply at the end of the pass replaces it. The panel hears about a container start from Docker's event stream at
once, and the same "no tunnels yet" rule set is kept next to the server's config so that the panel's own AWG
container and the host service apply it themselves before the server comes up (`Engine._save_hold`). It is written again after
every change of the settings: two of them can give the same rules in force and different ones there. Neither starts a server
without rules: the container puts in a closed guard, the host service (`system.UNIT_TEXT`) fails, and the panel, once its own
rules are in, starts it (`Engine._watch_server`) — `/run/awgr-rules` tells the service so where the host has no working `nft`.
A container the panel didn't make is started only behind its closed port (`system.gate_need`): no gate, no start. AWG exits wait while the 3.x module is loaded and the server's
interface is not up yet (`Engine.engine_pending`), so they don't start on `amneziawg-go` first. If
`awg syncconf` fails, or the server doesn't come up with new masking, the server's files are put back (`users._put_back`), so the files always
match the interface. A restarted container is another process, and its files are reached through that one, or through Docker when the whole
container is gone (`users._after_restart`).

## Routing

For every AmneziaWG or WireGuard exit N the panel creates a tunnel interface `awgrN` (a SOCKS5 exit has none: its packets go to `socksout.py`, see the table above) and sets up:

1. nftables `prerouting` puts a mark `MARK_BASE + N` on a client's packets;
2. an `ip rule` with priority `RULE_PRIO_BASE + N` sends marked packets to the table `TABLE_BASE + N`;
3. that table has `default dev awgrN` and a fallback route `unreachable`, so if the tunnel is gone
   nothing leaks;
4. SNAT to the tunnel address, MSS clamping and `rp_filter=2` complete the path.

`nftgen.layout()` builds the rule set and is shared with the sniproxy config, so policy names must
match. The accounting table `awgr_acct` is never rebuilt together with `awgr`, or counters reset
(`nftgen.ACCT_VER` is bumped when it changes).

Which exit a client uses is decided in `engine.resolve`: the chosen exit if it works, otherwise the
fallback; an exit over its monthly quota follows `quota_action`. With load balancing on,
`balance.Balancer` assigns the least busy exit (its load with the client's own traffic, against the channel width or the
speed limit) and moves a client only when a channel stays more than half busy. `data/balance.json` keeps who is on which
exit over a panel restart; until every exit has answered the assignments are temporary. A rule
with load balancing (`balance`, 1.24.0) has its own `Balancer` per rule (per client and rule for a client's own
rule): `Engine.rule_out` gives the exit it assigned, the rule's `balance_fb` when none works, Block while a ticked exit
is still connecting, and the rule's `quota_action` once its monthly limit is used up.

Load balancing leads clients, not devices (1.27.0, stage 3.2): inside a `Balancer` a client of several devices has the name
`c_…` (`RoutesMixin._people`), and all its devices get one exit — also when they are on protocols with different Defaults:
the first protocol's choice goes for the others if the exit is among theirs. The plans (`Engine.bal`, `rbal_plan`,
`own_bal`) and `data/balance.json` are by device key, so the file stays right however many devices a client has later. A
client's own balancing (`balance` and `balance_fb` in its record, `app/clbal.py`) is one more `Balancer` with the shared
exit speeds; `outbound` is the first of its exits, on disk — the one 1.26.0 may lead the client through without going past
the tunnel.

Every protocol has its own general policy (1.27.0, stage 3.1): the shared rules meant for its clients (a rule's `protos`; no
field — everyone) and its own Default with its own load balancing. AmneziaWG's Default stays in `routing`, the others'
is `settings.<protocol>.route`; **no record means "the same as AmneziaWG"** (`protos.route`, `routes`, `followers`), so
whatever looks for an exit in the settings goes through `protos.routes`, not through `routing.default`. On disk and in
backups a rule's `protos` is `settings.rule_protos`, and a rule that isn't for AmneziaWG is written switched off
(`protos.to_disk` / `from_disk`): the previous release knows nothing about protocols and would apply it to everyone.
In the browser (`js/core.js`: `shownProtos`, `defOf`, `ruleFor`; `js/routing.js`: `defaultsBody`) the tabs show one Default
row per switched-on protocol — one row without a name while at most one is on.
`Engine._policies` returns the other protocols' policies under the keys `@wg` and `@socks`. When one of them differs from
AmneziaWG's, a client the rules don't name — also a client the panel hasn't seen yet — is matched by its protocol: the
subnet in the router, the interface on the host (`nftgen.proto_lines`), `net_policy` in `sniproxy.py`, `nets` in
`dnsproxy.py`. When none differs, the ruleset and both configs are byte for byte what they were.

A client may be a router with a network behind it: more than one address in its `AllowedIPs`, and the packets come from any of
them (1.27.0). `app/behind.py` makes one table out of the clients' lists — network → the client's own address, the narrowest
first — and everyone who tells clients apart by the source address asks it: the ruleset (`nftgen.behind_lines`), `sniproxy.py`,
`dnsproxy.py`, the closing of connections (`ctflush.py`, `socksout.py`), the accounting by exit and rule and the speed limits
(`shaping._lans`). With no such client nothing is written anywhere, and the ruleset is byte for byte what it was. In container
mode the router takes only addresses of the inputs' subnets, so there it is a client's second address that counts.

Traffic by rule (1.24.0): every line of a policy chain sets a conntrack label with the rule's number — its place
among the client's enabled rules, `RULE_DEFAULT_SLOT` for Default — and the table `awgr_racct`
(`nftgen.racct_ruleset`, kept like `awgr_acct`: chains rewritten, sets with counters kept) counts bytes per client
and number. `sniproxy.py` counts its own connections, and those it handed over (the program reports them once a second), by `client|exit|number`; `Engine.rule_keys` maps numbers back
to rules for `traffic.py`. A QUIC verdict carries the number in `QUIC_SLOT_MASK`, which the chain `q_lab` turns into
the label and takes off before routing.

A rule's speed limit (1.24.0) is a pair of nftables `limit` objects; its connections also get labels
`RULE_LIM_BASE + j` and `RULE_LIM_ANY`, and the chains `rl_f` (forward) and `rl_i` (input) drop what is over the limit
where packets arrive. `sniproxy.py` passes `j` in `RULE_LIM_MASK` of its sockets' marks (and QUIC verdicts), the
`type route` output chain `c_rlim_out` jumps to `rl_lab`, which turns it into labels and takes it off before the route is chosen again; the
proxy uses it only once a ruleset with `rl_lab` is in (`_rlim_key`), and `c_guard_post` drops packets still carrying
it. Numbers `j` are kept between passes (`Engine.rule_limits`).

### Server addresses (1.25.0)

Incoming addresses only change what goes into client configs (`settings.client_host`, `extra_hosts`, a client's own
`chost`); since 1.25.0 `client_host` is always written (`Store.split_hosts`), so the panel address
(`settings.public_host`, `PUBLIC_HOST`, the TLS domain) no longer moves clients. `install.sh` hands its own address
change to the panel once through `data/client-host` (`Store._installer_host`).

Outgoing addresses (`settings.out_hosts`, the main one `out_main`, "" — the system address):

- In memory every exit field (`srcaddr.slots`: Default, rules, their fallbacks and quota actions, clients, exits'
  fallbacks and quota actions, the Telegram path) can be `direct@<ip>` or `direct@system`; plain `direct` is the main
  address. On disk and in backups it is `direct` plus `<field>_src` (`srcaddr.to_disk` / `from_disk`), so 1.24 reads
  Direct and sends it from the system address. An exit's `bind` is the address it connects from. `srcaddr.normalize`
  turns an unknown address into the main one and reports where (backup restore, a removed address).
- Each protocol has a main address of its own (1.27.0), and plain `direct` is the one of the client's protocol: in rules, in
  Default, as an exit's fallback and for DNS (`Engine.resolve(…, proto=)`). A domain rule reaches `sniproxy.py` and
  `dnsproxy.py` as the exit's string, so for a protocol whose main address differs from AmneziaWG's the string carries it
  (`direct~wg`, `srcaddr.tag`). A chosen address turns into plain `direct` (`srcaddr.fold`) only when it is the main one
  of every switched-on protocol the place is for.
- `Engine.resolve` gives `direct` (the system address), an `nftgen.Addr` or `block`: an address is used only while
  its state is `ok` and its path is live (`_addr_live`); otherwise the traffic is blocked, never sent from another
  address. An exit whose `bind` doesn't work counts as down and follows its fallback.
- Address K (1..`ADDR_MAX`) has the mark `ADDR_MARK_BASE + K`, an `ip rule` `ADDR_PRIO_BASE + K` and a table
  `ADDR_TABLE_BASE + K`. Host mode: the address on the WAN interface (label `<dev>:awgr`, recorded in `data/addrs.json`
  and `data/own-addrs` for uninstall), `default via gw dev wan src IP` in the table and `snat` in `c_addr_nat`
  (`srcnat - 1`, before Docker's and the system's masquerade). Container mode: a Docker network
  `zz-awgr-out-K` with `com.docker.network.host_ipv4`, attached to the router container with the lowest gateway
  priority; if Docker makes it the container's default anyway, the panel detaches it and marks the address failed.
  Guards: `c_forward` rejects a marked packet leaving through the wrong interface or with an unknown mark in the
  range; `c_addr_post` (`srcnat + 1`) drops it after NAT when the sender isn't the address. While rules are put in
  before the panel (`awgr-hold`), address marks block.
- States (`addr_rt`): `checking` → `ok` (the path probe through the mark sees the same address as a probe bound to
  it), `failed` after two failed checks of an address that worked (events and Telegram `addr_down`/`addr_up`),
  `bad` — never worked, taken out of the system until the Server tab is saved again. An incoming IP that equals the
  public address or what an outgoing address is seen as counts as present (1:1 NAT, AWS).
- An exit connecting from an address carries its mark: `FwMark` in the AmneziaWG config (`awgconf.with_fwmark`),
  `SO_MARK` on the connections of SOCKS5 exits to their proxy (`socksout.py`) and in the proxy's check.
- DNS on the server asks with the address's mark too; the check of a Direct path (whether the DNS servers answer from
  there) covers every Direct path — mark 0 and the address marks (`addr_marks`) — each with its own state
  (`dnsproxy.DirectPath`), always from the same address.
- The panel's own connections (updates, lists, lego through `srcnet.ConnectProxy`, `install.sh` via `AWGR_FROM`) go
  from `settings.own_src` while it works, else from the system address (`Engine.own_src`).
- A manual change of an exit choice (`api.routing.mutate_paths`) compares every client's path before and after
  (`Engine.paths`); only connections whose path changed are closed: `ctflush.py` in the engine target's network — the router container or the host (conntrack over
  netlink, by client and destination), `sniproxy.drop` for the domain handler, QUIC verdicts of clients whose domain
  rules changed; a SOCKS5 user's connections are reset by the input's program itself (`Engine._cut_socks`), so an app
  that only reads notices at once. An exit that stops while its clients go another way (its fallback, the other exits of load
  balancing), or comes back, closes the connections opened the other way (stage 3.1, part 5: `ctflush` "ways" — judged by the
  address the record masks the client with, so other clients and exits keep theirs; with the fallback Block they wait). A
  balancing move because of load closes nothing.

## Domain rules

Domain rules can lead to any exit. nftables redirects TCP 80/443 of such clients to
`sniproxy.py`, which reads the site name (SNI or Host header): a match is handed to the program of SOCKS5 exits
(`socksout.py`), which asks the proxy for the site by name, or goes to its original address with the mark of an
AmneziaWG exit or Direct, or is closed for Block; anything else goes to its original address with the client's policy
mark. Handing over means the client's socket itself (`SCM_RIGHTS` over a unix socket, `--hand`) with the bytes already
read: the handler is out of the way from then on, and the exit's limit, counters and breaks are kept in one place. A
connection the address rules led to a SOCKS5 exit is taken over the same way after it is open (`Session.join`); its
way is still chosen by nftables. If the program is gone, the connection is reset — there is no other way for it. The way
of a connection the handler keeps stays in conntrack (`c_pin`), since its socket's mark is a policy number that changes. A domain rule that leads where
everything else goes, with no address rules, changes nothing and turns no redirect on. A connection whose
original address is the handler itself was opened to its port directly, not redirected, and is closed. Once
the path is chosen, data is relayed inside the kernel (`splice`), so Python only reads the name and counts bytes
(`Relay`). A break on one side is a break on the other, after everything that came before it.

QUIC (UDP 443) of these clients is read by name too: the first packets of a new connection go to a kernel
queue (`nfqueue.py`, netlink without libraries), `quic.py` decrypts the Initial packets (their keys come from
the connection ID in the header, RFC 9001 / 9369), puts the ClientHello together from CRYPTO frames and
`sniproxy.py` answers with a mark: the exit's tunnel (an AmneziaWG exit, or a SOCKS5 exit with "Let QUIC (HTTP/3)
through the proxy", where it goes over UDP ASSOCIATE), the main table (Direct), a reject (Block and other SOCKS5
exits: the browser falls back to TCP, where the proxy gets the name) or "pass" to the address rules. A SOCKS5
exit without that box rejects UDP 443 for everyone routed to it, not only for domain rules. The decision,
"pass" included, goes into the conntrack mark for the rest of the connection. A ClientHello that doesn't come together in time
and QUIC that isn't Initial are rejected; no listener (`bypass`) or no `nft_queue` in the kernel means QUIC is
blocked for these clients, as before. Where no panel runs the handler — the rules before the tunnels, the rules before
the panel and the rules left when it stops — TCP 80/443 and UDP 443 of these clients are blocked
(`nftgen.generate(sni_wait=True)`), so the sites of their domain rules never go by the address rules meanwhile.

One DNS for every protocol (1.27.0): one set of DNS servers, DNS on the server and its encryption, and one
`dnsproxy.py` for the clients of every protocol (`Engine.dns_plan`): in host mode on the addresses of every switched-on
server in the tunnel, in container mode in the router on the router's link address, port 53. A protocol's switch only
changes the addresses and subnets it answers (a light reload, no restart). While DNS on the server is on, every plain DNS
query of the clients goes to the program: the ruleset has a `c_dns` chain (`nat` prerouting, `dstnat`) that redirects UDP
and TCP port 53 from the clients (each server's interface on the host, the inputs' subnets in the router) to any other
address to the program (`Engine.dns_targets`, `nftgen.generate(dns_to=…)`; in container mode each input's guard does it
first, to the router), and `c_forward` refuses the clients DoT and DoQ (TCP and UDP port 853, 1.26.0), so a phone with
"Private DNS: automatic" falls back to plain DNS. Both are in the rules before the panel too, so while the panel restarts
names don't resolve rather than go another way. DoH (port 443) can't be told from other HTTPS and goes the client's way.
A client config with DNS on the server names only the server's address in the tunnel (twice: Chrome's automatic DoH, a client
app that reads two addresses only). Where no panel runs, nothing answers at that address, whatever
**When the panel is stopped** says and after an uninstall that keeps the server (nothing ever goes past the
rules); the uninstall says to put another DNS server into the configs.
The shared DNS servers (`settings.client_dns`, up to four, in order) are the same entries as a rule's own DNS (`app/dnsaddr.py`,
below) except `h3://`: an IPv4 is asked the way **DNS query encryption** says, `https://…` and `tls://…` — as written. The program
always gets a named one with its address (`tls://name#192.0.2.1`, `Engine.dns_servers`): there is nobody else it could ask for it.
The panel looks the name up (every 10 minutes; the address known already stays while the answer has it) and keeps it in
`data/dns-names.json`; `#address` in the entry wins. When only the address changes, the program keeps its cache. Only the IPv4
entries go into client configs and to the SOCKS5 program (`users.dns_ips`), so without DNS on the server at least one is required.
On disk `client_dns` holds the IPv4 entries alone and the whole list is in `client_dns_all`. The time each server takes comes from the
names asked (`dnsproxy.ServerTimes`: the median on the path most names take); servers no name reached are asked only while
the Server tab is open (the panel touches `/run/awgr/dns-watch`) and only on the clients' paths.
DNS on the server (`dnsproxy.py`) asks the DNS servers the way the client's traffic goes — through its Default exit —
and resolves names from domain rules through the rule's exit (a name of a rule whose exit is blocked right now — connecting,
down with the fallback Block, a used-up limit — is refused; a Block rule's names go the client's way); all web traffic of
the clients with domain rules goes to the handler. For a client whose Default is Block (1.27.0, #65) each DNS server is asked the way the client's address
rules would take traffic to it (`Engine.dns_block_path`: `"each"` in the path, `dnsproxy.legs_of`), servers those rules
block aren't asked (all of them blocked — Direct for all; a client whose rules allow nothing at all — a refusal), and a server whose exit is connecting or down ends the list (a refusal, never the next server
another way); the cache and the joining of equal queries are per set of such paths.
On a Direct path, a name the shared servers didn't answer starts a check of the path in the background (`. NS` to every
server at once on a fresh connection, `CHECK_TIMEOUT`; one per path however many names wait): one slow name or one lost
packet passes it, a real block (DoH/DoT is often cut in Russia, China and Iran) fails it, and **Server** shows "The DNS
servers don't answer directly" (`dns_view`, `direct_down`; what to put first in the "DNS" field is in the READMEs). Names keep going
to the shared servers, and the first one they answer removes the line; after a failed check the next names without an
answer only extend it, without a new check, for `DIRECT_RETRY`. Paths through an exit have no such state.
Any path, shared servers and a rule's own DNS alike (1.27.0): a server that leaves a name unanswered — or keeps an
encrypted name waiting 1.5 s — is checked by itself in the background (`. NS` to it alone on a fresh connection, its path
and its way; `ServerState`; again after `CHECK_AGAIN` while it is in place, after `SERVER_RECHECK` while it is last;
never the last one in the queue). Silent to
its check, it is asked last on that path until it answers again (checked again every 30 s while names go that way); one
slow name moves nothing, and all silent keeps the order as written. The **Server** tab names such a server and the way it
doesn't answer (`last` in the program's counters file → `dns_last`).
One client doesn't take the names of the others (1.27.0): places at a DNS server on one path are dealt by client
(`dnsproxy.Seats`): eight at once, more while plenty are free, the rest of its names wait; when 64 wait and stand still for over half a
second, only that client is refused. A name that waits for a place longer than `QUEUE_WAIT` goes to the next server (`Busy`: not "silent", no check). When many
names get no answer, the **Server** tab says what share (`recent` in the counters file → `unanswered`).
Until 1.27.0 there were two more settings here (removed, owner's decision 2026-12-05): the **DNS filter** (the `dom4`
set in its own table `awgr_dom` with a mark bit) and the **Fallback DNS for "Direct"**. An update drops them from the
state and backups once (`store.DNS_GONE`, with their files `dns-set*.json` and `dom-wide.json`; a fallback that was on gets one
event — `store.TELL`, said by `Engine.tell` at the panel's start), and the first pass on a
target deletes the old table after the panel's own ruleset is in (`Engine._drop_old_dom`; `routernet.clean_input` for an
input moved from an older release).
A rule's own DNS servers are entries (`app/dnsaddr.py`): an IPv4 (plain DNS), `https://name/path` (DoH over
HTTP/2 or HTTP/1.1, whichever the server picks; HTTP/2 in `app/dohttp.py`, HTTP/1.1 in `dnsproxy.py` itself), `h3://name/path` (DoH over HTTP/3 only) or
`tls://name` (DoT), each asked exactly as written (`dnsproxy.srv`). A service name on the Direct path from the system
address is resolved by the panel (`Engine.dns_lookup`) and passed as `tls://name#ip`; on a path through an exit or
**Direct — address** dnsproxy.py looks it up the same way (`_name_addr`): the shared DNS servers through that exit or from
that address (from an address also the shared servers as plain DNS, when they don't answer encrypted), so the lookup
never leaves past the exit or from another address. On disk and in backups a rule's `dns` keeps the plain addresses only,
the whole list goes to `dns_all` (`dnsaddr.to_disk` / `from_disk`), so an older panel asks the usual servers instead.

The panel looks at the handler and at `dnsproxy.py` every second: each touches a heartbeat file every second, and a program that
exited or stopped touching it (`SNI_HANG`, `DNS_HANG`) is restarted (a DNS program that died within `DNS_LIVED` seconds of its
start — after a minute, and the **Server** tab says so). While the handler is down, redirected connections are refused.
When domain rules can't work at all (the handler isn't running), the panel builds the table without the redirect, so
listed sites follow the address rules — or, with `routing.strict`, the policies that have domain rules become a block.

## Speed limits

`shaping.plan_groups` builds `tc` commands (HTB; `ifb` devices for incoming traffic) and
`Engine._sync_shaping` applies them. Only queues owned by the panel (`shaping.HANDLE`,
`shaping.IFB_PREFIX`) are touched. Nothing set means one `tc qdisc show` per target (to clear leftovers) and nothing else.
Each protocol has its own shared limit and its own clients (1.27.0): in the router one tree on the link with a branch per
protocol, picked by the client's subnet; on the host a tree on each server's interface (`awg0`, `awgw0` and `awgs0`, the
host end of the SOCKS5 input's cable) with its own `ifb` (`awgq0`, `awgqw0`, `awgqs0` — `shaping.ifb_of`). `Engine.shaping_plan` takes the protocols from `system.client_groups`.
A client of several devices has one queue per protocol, with a filter for every address. Its limit over two or three
protocols is split among those queues once a second by what each one is carrying (`app/engine/split.py`, `tc class change`,
counters from `app/tcread.py`): the shares never add up to more than the limit; if the kernel doesn't answer, they are equal.

## Panel state

- `state.json` — settings, clients, exits, rules. A new field needs a default in
  `store.DEFAULT_STATE`, an input check in `app/checks.py` (client settings of the server: in `users.py`),
  used both by the API handler and by backup restore (`clean_backup_state` drops unknown fields; where a
  backup always got a default instead of an error, it still does — `checks.forgive`). It is written with
  `fsync`; the previous version stays as `state.json.bak`, and the panel starts from it when `state.json`
  is damaged. State and backups of earlier releases are kept in `tests/fixtures/old` and must load as
  before (`tests/test_old_files.py`).
- A restore (`api/backup.py`) closes the clients of the servers it is about to write first (`Engine.shut`: `drop` lines at the
  top of the rule set in place); the pass after it opens them with rules that know their addresses. Clients of the other
  servers notice nothing.
- Lists live inside rules: a list that is no longer in any rule (shared or a client's own) is deleted when the rules are saved (`api.routing.drop_unused_lists`).
- Texts of the lists typed in by hand (networks and domains, up to 2 MB each) are not in `state.json`: each
  is in `data/texts/<id>-<tag>.txt`, and the list in the state has an empty `source` and the file's tag
  `text`. Read a text with `Store.list_text`; a backup is `Store.snapshot(texts=True)` (texts inline, as
  before 1.21.0). A new text gets a new file written before `state.json` refers to it; the previous one
  stays while `state.json.bak` needs it.
- `traffic.json` — counters (`traffic.FORMAT` stays 2 so older panels can still read it).
- `tls.json` — HTTPS settings for this particular server, with the Cloudflare API token when the domain is verified
  through Cloudflare DNS (1.24.0); written `0600`, not part of backups.
- `/api/state` is polled every few seconds, so keep it small (CPU and memory come with every answer, outside the tag; the clients' live speed, `speeds`, only when the browser is on the Clients tab and sends `X-Speeds: 1`); load big data with separate requests,
  and read the state once per request (`store.snapshot()` copies all of it). The server keeps connections
  open (HTTP/1.1) and compresses text responses from `web.GZIP_MIN` bytes; static files are compressed once per
  version (`web.gzip_static`). Pages refer to static files as `static/v-<tag>/…` (`App.static_tag`: a hash of the names,
  times and sizes of all of them), sent as `immutable`: the browser keeps them until an update changes the tag. Public routes (`/s/…`) check the link's key with `store.peek`, without a copy (a wrong key costs nothing); the answer for a valid key is built by `share_info`, which takes one state copy.
- Requests that change something must come from the panel's own page (`api.auth.same_origin`: `Sec-Fetch-Site`,
  or `Origin`): the `SameSite=Strict` cookie is also sent from other pages of the same site.

## Interface and texts

The browser UI is plain JavaScript in `app/static` and loads nothing from third-party hosts.
Every string exists in four languages (ru, en, zh, fa) in `app/static/i18n.js`; the server returns
`Msg("key", **params)` and the browser translates it. Telegram texts are in `notify.TEXTS` and `tgbot.py`; when the bot
has to show a panel message (an error), `app/uitext.py` reads the same dictionaries from `i18n.js`.

Questions before an action are the panel's own, never the browser's `confirm()` (1.25.0): `ask()` in `core.js` puts a
button-on-the-page question into the bar `#askbar` above `main` (polling redraws only `main`) and a button-in-a-window
question into that window's footer. Unsaved changes on Routing and Server keep the tab and light up its save bar; what
saving the Server tab does (restart, clients made outside the panel, addresses that move) is listed in that bar, and fields
whose change needs new client configs without showing it (masking, MTU, keepalive, DNS) say so in orange under the field. The Server tab shows one protocol at a time
(1.27.0): a protocol picker at the top over `GET /api/server` → `protos` (AmneziaWG's fields at the top of the answer,
another protocol's in its own block, `wg`), and every field below belongs to the picked one — `srvView()` reads it,
`srvField()` names it in `data-field` the way `api/server.proto_field` names its errors (`wg.port`), and Save sends it
at the top of the body (AmneziaWG) or in the protocol's block; a new protocol is one more entry in `protos.PROTOS` and
`PROTO_TITLE`. Changing the protocol with unsaved changes keeps it and lights the save bar. A protocol whose fields differ
draws its own set: SOCKS5 (1.27.0) has "Accept connections" (`socksAccept`), a TCP and UDP port, a subnet that changes
with users too, its State and wrong passwords a day (`socksKv`), and no MTU, keepalive or "DNS in configs".

## Other parts

| Module | What it does |
|---|---|
| `tlsmgr.py`, `tlsconf.py`, `webfront.py` | HTTPS: Let's Encrypt (lego; HTTP-01 on port 80 or through a web server, DNS-01 through Cloudflare), own certificate |
| `notify.py`, `tgbot.py` | Telegram notifications and control (a client there is a person with devices — `groups.people`; an action goes through `Bot._client_now`, which refuses a button of an earlier message; every Bot API request goes through `notify.Paths`: the chosen path, then other working exits — never Direct after an exit; "Turn on the bot" is the main switch); clients who opened their invitation see their own access in a private chat (bindings in `data/tgbot.json`, checked against the personal link's key on every message) and, if on, get reminders about the end date and the limit (`Notifier.client_fn` → `Bot.remind`, sent by the `tgbot-remind` thread) |
| `socks.py`, `probe.py`, `netns.py` | SOCKS5 exit health checks (`check_in`, run by `engine/tunnels.py`), the check behind a tunnel (`probe.beyond`) and the external IP probe. The checks that run by themselves are threads of the panel inside the exits' network (`netns.inside`), not programs: fifty programs a minute took half a gigabyte |
| `health.py` | The panel's own liveness for Docker `HEALTHCHECK` (a connection to its port) |
| `lists.py`, `domains.py` | Network lists (countries, ASN, by link, by hand) and domain lists (matching a name); several entries on one line (`several`, kept one per line for older panels) and the lines typed by hand that aren't understood (`unread`). A v2fly list by link is read with the files next to it that it refers to (`include:`, `lists._site_file`); marks after a site (`@cn`) are left out and never kept (`one_per_line`: older panels don't know them) |
| `countries.py` | Data of **Ready-made rules** (1.27.0, stage 5.1): each country's zones and DNS, the link of the IP-checker list. The rules themselves are put together by `_ready_rules` in `api/routing.py` (`POST /api/country-preset`): countries go last, IP checkers first, a second press makes no copies |
| `limits.py` | Clients' end date and traffic limit |
| `i18n.py`, `version.py` | `Msg` (a text key with parameters, translated by the browser) and the version |
| `dnsaddr.py` | Entries of DNS servers, a rule's own and the shared ones (IPv4, DoH, DoT, `#address`): parsing, service names, the disk form older panels understand |
| `dohttp.py` | DoH over HTTP/2 (own frames over `ssl`, chosen by ALPN) and over HTTP/3 (`h3://`: QUIC of the system's OpenSSL 3.2+ through `ctypes`, in its own threads) for `dnsproxy.py` |
| `selfupdate.py`, `updates.py` | Update check and self-update from GitHub releases |
| `awgconf.py`, `awgserver.py`, `cps.py` | AmneziaWG configs and the I1–I5 masking templates. Another program may add and delete clients in the server's file: it cuts the text at every `[` and appends to the end, so `ServerConf.render` writes switched-off clients first, closes each with `#[end]` and leaves the highest address in use where such a program looks for it (`#awgr:last`) |
| `tgreq.py` | A request through an exit (Telegram, list downloads, a name's address), run inside the engine target's network (the router container or the host) with the exit's mark |
| `totp.py` | Two-factor sign-in codes (RFC 6238); the secret is in `data/totp.json` |
| `qr.py`, `static/qrcode.js` | QR codes: PNG for Telegram (no third-party library), the browser's own for the panel and the client's page |
| `tgcard.py`, `tgcard.atlas` | The bot's menu, Status and Exits pictures (PNG, no third-party library): the words, ASCII characters and icons are alpha masks in `tgcard.atlas`, made by `tools/tgcard_atlas.py` in Chrome — run it after changing the `pc_*` / `ps_*` texts in `tgbot.py` (`AtlasTest` fails until then) |
| `static/share.html`, `static/share.js` | The client's personal page (`/s/…`, no sign-in): config, QR code, traffic and term |
| `hostnet.py` | The host's addresses, CPU and memory without outside requests (`/proc`; the panel runs in the host's network) |
| `initserver.py`, `movehost.py`, `uninstall.py` | Run by the installer: a new AWG server in the `amnezia-awg2` layout, moving the container's server to the host (or into the panel's own container — `movehost own`: from a container the panel didn't make, or the server on the host when host mode is left), removing the panel's routing (in container mode — the router, its link and the input's guard) |
| `wginput.py` | The plain WireGuard input (1.27.0): its subnet (the first free /24 after AmneziaWG's) and random port, its config and guard file, the container `awg-router-wg` made, joined to the link and started; made again on a new port or image; the switch (stopped, no autostart), the port check and change, and its removal on a rollback, uninstall or a move to host mode; in host mode — its service on the host (`unit_text`, `ensure_host`, `start_host`, `stop_host`, `remove_host`) |
| `socksbox.py` | The SOCKS5 input on the panel's side (1.27.0, stage 2.4): its users (`add_user`, `set_password`, `apply_users`; what a user needs to connect — `tg_link`, `proxy_url`), its folder `<install>/awg-server/socks` (the panel's file `socks.conf` — subnet, port and users with their logins and passwords, the same shape as a WireGuard server's config; only the subfolder `run` goes into the container), its subnet (the first free /24 after the other inputs) and random TCP and UDP port, the program's settings file every pass (salted hashes, never passwords), the container `awg-router-socks` from the panel image (no published ports, only the link), the switch (stopped, no autostart), its removal, the port opened in the host's network and handed to the program (`hand_port`), a new port or subnet (`set_server`, `renumber`), the port's firewall (`fw_sync`, `fw_drop`) and the local addresses for its links (`local_hosts`) |
| `socksstart.py` | The start of the SOCKS5 input's container: its guard first (no guard file — no program: it waits for the file), the users' `local` route and their one way to the ready address, then the program as its own user without capabilities |
| `socksinput.py` | The SOCKS5 input's program (1.27.0, stage 2.4; standard library only, in its own container from the panel image): SOCKS5 with a login and a password only, CONNECT and UDP ASSOCIATE, every user's connections and name lookups from that user's own address in the input's subnet, IPv6 destinations refused (0x08), password guessing limited per address (IPv6 /64, /48), "Accept connections" by the real source address, users changed without cutting the others; the port and its reserve UDP ports are opened by the panel in the host's network and their sockets handed over the control socket (`control`, `listen_sockets`); each login of one client address has a UDP port of its own (`Place`); `build_config` / `write_config` — its settings file for the panel (salted password hashes) |
| `linkup.py`, `leave.py` | Run by the installer (container mode, 1.27.0): the link network and the router container, our own AmneziaWG container joined to the link with its guard file before its first start; going back below 1.27.0 or to host mode — everything back into the AmneziaWG container (`routernet.dismantle`); from host mode back to container mode — the AmneziaWG server on the host stopped first (or already moved into our own container by the installer), then the panel's rules and exit tunnels off the host (`leave --host`); a container started behind the closed port (`leave --start`) |

## Tests

`python3 -m unittest discover tests` runs without root. The network tests (`tests/*_e2e.py`) need
root and run real nftables, tunnels and `tc` in network namespaces; CI (`net-tests.yml`) runs them for every change
to `main`, except `addrs_docker_e2e.py` (an address's Docker network on any Docker version), which is run by hand.
A draft release is made only after its own archive was installed by the real installer (`release.yml`): as an update from the latest
release with a rollback and an uninstall (`try`, `tests/e2e/upgrade.sh`) and as a first install by the README's command (`fresh`,
`tests/e2e/restart.sh` with `E2E_SRC`), in both modes, on both CPUs and on Ubuntu 26.04, whose AppArmor guards `/usr/bin/wg` — that is why
the image keeps `wg` in `/opt/awg-router/bin`.
The container mode of 1.27.0 is checked by `router_e2e.py` (both inputs — AmneziaWG and plain WireGuard — → link →
router in namespaces, both kinds of link) and by `container_e2e.py` on real Docker with a real AmneziaWG client and a real
kernel WireGuard client (the `veth` job of `net-tests.yml` forbids macvlan); `wg_compat_e2e.py` checks that the plain
WireGuard server speaks with plain WireGuard clients on the kernel and on amneziawg-go without masking, both ways.
An address's own ports are one scenario for both modes (`in_srv.py`): its clients are reached by the server's own default route, as
people's are, or a server that answers from the wrong address goes unnoticed. Host mode of 1.27.0 is checked by `host_e2e.py` (the `host` job: its own machine, since it resets the firewall, turns on
ufw and unloads the wireguard module): both servers as services on the machine, the panel's real pass, real kernel
WireGuard and AmneziaWG clients, a site and an exit behind the host.

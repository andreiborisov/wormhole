# 🪱🕳️ Wormhole

> Ever been stuck behind a restrictive network that blocks the tools you rely on every day?

> Wormhole burrows a tunnel through the wall. Connect your devices to a Tailscale network, and blocked sites open as if the wall was never there — while everything else continues to go direct.

## 🧠 How it works

Wormhole runs [sing-box](https://sing-box.sagernet.org) on two or more nodes. Every node hijacks DNS the same way; **which** domains and CIDRs it captures, and **whether** it exits locally or hairpins to a peer, come from its profile and the client mode.

- **ru nodes** — sit inside networks that block foreign services. They FakeIP-hijack DNS for the include catalog, advertise matching CIDRs via Tailscale, exit known-good destinations locally, and forward the rest through an encrypted tunnel to a peer.
- **non-ru nodes** — sit in open networks. They receive tunnel traffic and send it out, and can hijack a smaller catalog (typically Russian services) for clients that need those from abroad.

Clients join the Tailscale network and route matching prefixes through the nearest node — no per-app configuration needed.

The setup is fully symmetric: every node runs the same configuration and can peer with any other, so you can deploy as many nodes in as many regions as you need.

## 💾 Installation

### Requirements

- [Ansible](https://docs.ansible.com/ansible/latest/installation_guide/intro_installation.html)
- Node.js on the Ansible controller (used to compose rule sets and pack client zips)
- [7-Zip](https://www.7-zip.org) (`7zz`) on the Ansible controller (AES-256 client zips)
- [sing-box](https://sing-box.sagernet.org) on the Ansible controller (compiles profile, include, and direct rule-sets)
- At least two fresh VPS instances with root access (one `ru`, one `non-ru`)

#### For automatic setup

- [fish](https://fishshell.com) 3.2+

### 1. Install dependencies (macOS only)

```fish
brew bundle
```

### 2. Configure an inventory

Each deployment is a directory under `ansible/inventories/` (gitignored). Copy the example and name it after the deployment:

```fish
cp -R ansible/inventories.example ansible/inventories/production
```

Edit `ansible/inventories/production/hosts.local.yml` and fill in your server IPs, each host's `rules.profile` (`ru` or `non-ru`), and the per-host `users:` allow list. Map people to devices in `group_vars/all/user_devices.yml`. Tailscale nodes are named `{{ tailscale.base_hostname }}-<entry>-<exit>` (default base `wormhole`), advertise the profile CIDRs, and advertise themselves as exit nodes.

### 3. Fill in secrets

Edit `ansible/inventories/production/group_vars/all/vault.yml` with a real Tailscale auth key, a strong password for the links between nodes (`vault_hysteria2_password`, used by both peer-link transports), and per-user `vault_zip_passwords` (AES-256 zip for that person's config folder):

```fish
# Generate a password:
openssl rand -base64 32

# Get a Tailscale auth key:
# https://login.tailscale.com/admin/settings/keys
```

`vault_zip_passwords` is a map of user name → zip password, one entry per key in `user_devices`.

### 4. Run setup

```fish
fish setup.fish production
```

The inventory name is required and must match a directory under `ansible/inventories/`. This will bootstrap SSH key authentication on all nodes, encrypt your secrets, install Ansible collections, and provision everything end to end.

Playbooks probe every inventory host over SSH. If the controller cannot reach a node, they jump through another key-reachable host (shortest path, then inventory order — max two hops). You do not set `ProxyJump` in inventory. `--limit` still probes the whole inventory so a limited host can use another node as a bastion.

## ⚙️ Configuration

### Rule catalog

Named sets are paths under `rules/domain/` and `rules/cidr/` (no `.json`). The same path on both trees is one set (domains + CIDRs). A profile entry may be a file or a folder: `international` loads every international domain and CIDR, `international/social` only that subtree. Profiles `rules/profiles/ru.json` and `rules/profiles/non-ru.json` list which paths a node loads:

- `include` / `exclude` — capture catalog (FakeIP DNS + split `AllowedIPs` + GL.iNet `{entry}-{exit}.txt`)
- `direct` — subset of `include`; local-exit dest match on auto/direct client modes only
- `route_exclude` — subset of `include`; its CIDRs get no routes on split clients and Tailscale, to keep their number down (see [Route compression](#route-compression)). Everything else still has them: the dest rule-sets and the GL.iNet list
- `always_direct` — disjoint from `include`. Split clients never catch it (ISP). GL.iNet `{entry}-{exit}-always-direct.txt` keeps those dests on the ISP. DNS uses real IPs (never FakeIP). **direct** `0.0.0.0/0` unmatched stays this node. **full** (hop-policy) sniffs real-IP TLS/HTTP/QUIC and dest-matches `always_direct.srs` to this node; other unmatched still goes to the peer.

Hop is `include` minus `direct`. A host can add or drop paths:

```yaml
rules:
  profile: ru
  include: [] # extra capture paths (file or folder)
  exclude: [] # drop a path or subtree from the profile
  direct: [] # extra local-exit paths (must already be in include)
  always_direct: [] # extra ISP-only paths (must not overlap include)
  route_exclude: [] # extra paths without client routes (must already be in include)
```

Missing `rules.profile` fails the playbook.

**Domains** in `include` are a sing-box rule-set compiled on the Ansible controller (`profile.srs`). They FakeIP-hijack DNS. Include dest (`include.srs`: domains **or** CIDRs) hairpins to the peer. Direct dest (`direct.srs`) local-exits, but only for auto/direct clients — and **before** include, because `direct ⊂ include`. `always_direct` stays real-IP DNS; hop-policy sources sniff non-FakeIP dests and local-exit `always_direct.srs` (auto/direct are not sniffed). Edit a file under `rules/domain/ru/` or `rules/domain/international/`, then re-run the playbook.

**CIDRs** in `include` are composed at deploy time into Tailscale `advertise_routes`, split-mode WireGuard / AmneziaWG `AllowedIPs`, and dest rule-sets (orthogonal to FakeIP/domain matches). The first two are IPv4 only, leave out `route_exclude` and are compressed with loss (see [Route compression](#route-compression)). Edit a file under `rules/cidr/` (same relative path as the matching domain set when both exist), then re-run the playbook. A GitHub refresh of JSON does not update advertised routes.

Upstream CIDR lists are defined in `rules/cidr/sources.json`. Refresh the compressed JSON locally, or via the daily GitHub Action. GL.iNet `.txt` maps are local-only (`extract_rules_to_txt.mjs`). These endpoints are public; do not commit `.env` or secrets. The Node script is the source of truth; `act` checks the workflow wrapper. `--bind` keeps generated JSON on the host. Apple Silicon may need `--container-architecture linux/arm64`. Fetch needs network (`act`'s default Docker network is enough).

A set takes one `source` or merges a `sources` array. `json-ips` collects every address in a JSON document. `"widen": "rdap"` replaces each fetched address with the network it is registered under (RDAP via ARIN, which redirects to the other registries), so a feed of a few rotating addresses still yields a stable block; it refuses networks larger than IPv4 `/12` or IPv6 `/29`. Discord's voice and video servers come from its own ping list (`latency.discord.media/rtc`) this way. The widened block is Cloudflare's registered network, which also holds the CDN ranges in `international/infrastructure/cloudflare`. The overlap is intended: auto/direct clients match `direct` before `include`, so CDN traffic still exits locally and only the rest goes to the peer.

```fish
node scripts/compose_rules.mjs --profile ru
node scripts/compose_rules.mjs --self-check
node scripts/extract_rules_to_txt.mjs   # writes rules/paths/<entry>-<exit>.txt and -always-direct.txt
node scripts/update_cidr_rules.mjs
act workflow_dispatch -W .github/workflows/update-cidr-rules.yml --bind
```

#### Route compression

The hosting sets add up to about 9,000 ranges (AWS, Oracle, HostPapa, Clouvider and OVH hold most of them), many of them lone /24s. sing-box handles that in a rule-set, but every client has to install one route per range, and an iOS tunnel has been [reported](https://developer.apple.com/forums/thread/723156) to run out of memory somewhere between 1,024 and 2,048 routes. So the routes clients and Tailscale get (`AllowedIPs`, `advertise_routes`) are joined into larger blocks, which also take in some addresses no set lists.

`route_cost` in `rules/profiles/<name>.json` sets how much: ranges are joined when that adds at most this much space per route saved, in addresses. Left out or `0`, only exact merging is done. For the same number of routes, no other list adds less space. Joining never takes in private, CGNAT, FakeIP or other reserved space, or an inventory host's `ansible_host`.

| `ipv4` cost | IPv4 routes | Added addresses  | Of those registered in Russia |
| ----------- | ----------- | ---------------- | ----------------------------- |
| 0           | 2,389       | 0                | 0                             |
| 1,024       | 1,773       | 0.17M (0.2%)     | 0                             |
| 4,096       | 1,619       | 0.56M (0.5%)     | 0                             |
| **8,192**   | **1,513**   | **1.33M (1.3%)** | **1,536**                     |
| 16,384      | 1,418       | 2.77M (2.7%)     | 1,536                         |
| 32,768      | 1,271       | 6.92M (6.8%)     | 55,040                        |
| 65,536      | 1,142       | 14.19M (14%)     | 81,664                        |

Measured on 2026-12-17. Past 8,192 each route saved costs far more space.

Compression alone doesn't get every set under 2,048 routes: all of them would need 2,998. So `route_exclude` in the profile names the less important sets that split clients go without: Clouvider, Contabo, Glesys, GTHost, HostPapa, iomart and Oracle. That leaves 1,513 routes, plus the FakeIP range, the tunnel's own subnet and the IPv6 block below. auto and strict clients and Tailscale reach those networks through their ISP, unless a domain set lists the site (FakeIP is always routed). direct and full clients and the GL.iNet list still catch them. `compose_rules.mjs --self-check` fails once the `ru` profile needs 2,048 routes or more. Compare again after the lists change:

```fish
node scripts/compare_route_costs.mjs --profile ru --country ru
```

Clients get no IPv6 routes: the nodes' DNS answers no AAAA query, and AmneziaWG / WireGuard clients have no IPv6 address. auto and strict configs route `2000::/3` (all public IPv6) into the tunnel, where it goes nowhere, so apps that bring their own IPv6 addresses fall back to IPv4 instead of going around the VPN. direct and full do the same with `::/0`. Tailscale and the GL.iNet list have IPv4 only. The CIDR JSON and the dest rule-sets keep IPv6, for what VLESS and Tailscale clients send to a node.

GL.iNet `.txt` lists keep the exact IPv4 ranges: the router matches them in an ipset, [reportedly](https://github.com/kolaqsq/glinet-geo-lists) with room for 65,536 entries.

Only the routes are widened. The dest rule-sets (`include.srs`, `direct.srs`) keep the exact ranges, so an added address counts as unmatched: **auto** exits it at this node, **strict** and Tailscale send it to the peer. Tailscale drops routes nobody approved, so after a deploy that changes them, approve the new ones in the admin console unless `autoApprovers` covers them.

Four AmneziaWG / WireGuard configs per entry-exit (`wormhole-{entry}-{exit}-{mode}.conf`). Catch (what can enter the tunnel) is independent of dest classification:

- **auto** — split catch (`include`); unmatched default is this node; dest **direct then include**
- **strict** — split catch (`include`); unmatched default is the peer; dest **include only** (no `direct.srs`). `always_direct` stays on the ISP
- **direct** — `0.0.0.0/0`; same dest and unmatched default as auto (phones; GL.iNet)
- **full** — `0.0.0.0/0`; dest **include** then unmatched peer, except sniffed `always_direct.srs` local-exits this node

auto and direct share a VPN key and IP; strict and full share another. GL.iNet catch is **not** AllowedIPs: use one **direct** tunnel (`0.0.0.0/0`, VPN DNS), load `{entry}-{exit}.txt` (include domains + CIDRs) as the VPN policy list, and `{entry}-{exit}-always-direct.txt` as ISP-only. VLESS emits only `direct` and `full` URIs.

From a client (not a mesh node), probe a site against a profile:

```fish
node scripts/check_site.mjs https://brew.sh/
node scripts/check_site.mjs --profile non-ru --json https://ozon.ru/
```

### VPN subnets

AmneziaWG and WireGuard `/24`s are computed from the inventory directory name plus each host name (`development|ru-1|awg`, …). Set reserved LAN ranges in inventory so allocated subnets never overlap them:

```yaml
all:
  vars:
    vpn_reserved_cidrs:
      - 10.0.0.0/16
```

If a host still has `awg.subnet` / `wg.subnet`, those values are kept (production can stay pinned until you delete the keys).

Every run computes the subnets of the whole inventory, `--limit` runs included, so a limited run renders its hosts' client configs and `awg-in.conf` with the same addresses as a full run.

Client tunnel IPs belong to `user|device|policy` (`direct` or `full`), not to the short config filename. A device gets one IP per policy in each exit's subnet, the same on every entry node. The playbook saves them in `ansible/local/<inventory>/client-ips.json`, next to `keys/`:

```json
"10.180.78.0/24": {
  "andrei|slate|direct": "10.180.78.244",
  "andrei|slate|full": "10.180.78.147"
}
```

- A device keeps its IPs for as long as it is listed. A new device starts at the slot its hash picks and takes the next free one, so adding or removing a device never changes anyone else's `Address`.
- A run over every inventory host frees the IPs of devices that no host lists any more. A `--limit` run, or one where a host failed, only adds IPs.
- With no file, IPs come from the hash alone, as before the file existed, so the first run after upgrading saves the IPs that are already deployed. Make that run before you add or remove devices: in a run that does both, the hash alone could still move someone.
- Keep the file with `keys/`. If it is lost, the next run starts over from the hash, and anyone whose IP then differs has to re-import their configs.
- To give a device a new IP, delete its lines and re-run. If the file can't be read, or an entry is outside its subnet, on a reserved address (`.0`, `.1`, `.53`, `.255`) or shared by two devices, the playbook fails instead of reassigning anyone.

### FakeIP ranges

sing-box FakeIP space (`198.18.0.0/15` and `fc00::/18`) is split across the unique `rules.profile` values in that inventory's `hosts.local.yml`, not per host and not from files under `rules/profiles/`. Names are sorted, then the pools are divided into the next power of two equal CIDRs (two profiles → halves; a third profile would use `/17` and `/20`, with one slice unused). Hosts that share a profile share the slice, so adding or removing a node does not change FakeIP. Adding a **profile** does; re-import auto/strict client configs after that.

### Client configs

People and devices live in `group_vars/all/user_devices.yml`. Each host lists who may connect with `users:`. After render, configs are `configs/{user}/{device}/{protocol}/wormhole-{entry}-{exit}-{mode}.conf` and each person gets one AES-256 `configs/{user}.zip` (password from `vault_zip_passwords` in vault).

```yaml
# group_vars/all/user_devices.yml
user_devices:
  andrei:
    devices: [slate, macbook, ipad, iphone]

# hosts.local.yml (per host)
users: [andrei, karina]
```

Each run writes its hosts' configs over the previous ones, then removes what it no longer renders:

- A run over every inventory host keeps only what it rendered in the folders of the people in `user_devices`, so configs of removed devices and exits leave the folders and zips, and someone no host lists any more loses their folder and zip.
- A `--limit` run, or one where a host failed, removes only the outdated configs of the hosts it ran on (`wormhole-{host}-…`) and leaves every other entry's as they are, so each zip still holds all entries.
- A removed device keeps its configs for the nodes outside a limited run, which accept it until they are re-run. The next run over every host removes the rest and frees its IPs.

### Adding a node

Add a host to that inventory's `hosts.local.yml` with its IP, peer list, `users:` allow list, and `rules.profile`, then re-run. If the new node is not reachable from the controller, the playbook jumps through an already-keyed inventory host automatically.

```fish
cd ansible
ansible-playbook -i inventories/production site.yml
```

### Updating images

Pin new versions in `image_tags` (`sing_box`, `amneziawg`) in the inventory's `group_vars/all/vars.yml` and re-run the playbook. The sing-box config targets 1.14; with an older pin it keeps `dns.independent_cache`, which 1.14 deprecates and 1.15 refuses.

### Throughput tuning

On a single-vCPU node, the userspace data path (amneziawg-go, the sing-box TUN and, with Hysteria2, QUIC between nodes) is the ceiling. Set these per host in `hosts.local.yml`, or for every host in `group_vars`:

- `peer_link.transport` (default `anytls`) — how this node reaches its peers. `anytls` is AnyTLS over TCP with Reality, on `peer_link.port` (default `8443`, TCP). The kernel runs that TCP with TSO/GRO, so sing-box only copies streams, and there is no send rate to tune. `hysteria2` is QUIC on `hysteria2.port` (default `8443`, UDP). A node runs only the inbounds its peers dial it with (and the self-signed certificate of the Hysteria2 one only for it), so switching a host's transport needs a run on its peers too: run them together. On single-vCPU dev nodes, an AWG client whose traffic crossed ru→fr got ~520–580 Mbit/s both ways over AnyTLS, with the entry's sing-box at 8–12% CPU, against ~290–460 over Hysteria2 with Brutal at 500 (sing-box at 35–46%) and ~195 with Brutal at 200. Reality answers a probe of the port with the real certificate of `peer_link.domain` (default `www.microsoft.com`), and the dialing node checks its peer's key (the Hysteria2 outbound accepts any certificate). It reuses the node's VLESS keypair, and the password is `vault_hysteria2_password`. `peer_link.min_idle_session` (default `3`) keeps up to that many idle sessions to each peer open instead of closing them after 30 s, so a new connection usually skips the TLS handshake. Use `hysteria2` on a host whose path throttles or cuts long TCP connections.
- `hysteria2.down_mbps` (default `0`, BBR; only with `peer_link.transport: hysteria2`) — the rate this node asks its Hysteria2 peers to send at. A non-zero value makes the peer use Brutal at that fixed rate and raises `net.core.rmem_default` to 2 MiB: sing-box's Hysteria2 outbound never sizes its socket, and the kernel's 208 KB overflowed on ordinary bursts. With BBR, a receiver that fell behind lost 70–80% of the QUIC and the peer re-sent up to 4.6× the goodput. Brutal never backs off either, so set it per host to what this node can process under real load, not to the raw link speed. Measure with demand above the rate while AWG clients are active, e.g. a temporary SOCKS inbound on the node's sing-box pulling a fast server with several streams alongside a client download. Find the highest rate whose peer sends ≤ ~1.1× the goodput, then leave headroom below it. On single-vCPU dev nodes that ceiling was 600 both ways, while the link carried over 1.5 Gbit/s: 800 added only overhead, and 2000 collapsed throughput to 238 Mbit/s. 500 left headroom. Upload keeps BBR.
- `egress_shaping.mbps` (default `0`, off) — shapes everything the node sends to this rate (Mbit/s) with [cake](https://man7.org/linux/man-pages/man8/tc-cake.8.html), as the root qdisc of `egress_shaping.interface` (default: the interface of the IPv4 default route). It is for a node whose provider caps its egress behind a deep buffer. A fast transfer fills that buffer, and everything else the node sends waits behind it. On dev, fr's egress was capped at ~710–800 Mbit/s (it varied over the afternoon). A download over the AnyTLS peer link raised every RTT across it from ~50 to ~115 ms, and the p99 of a small request on an open connection to ~500 ms. Shaping a little below the cap moves the queue into cake, which keeps it short and lets small flows pass big ones. With fr at 680, the RTT under that download stayed at ~51 ms and the p99 at ~90 ms, at ~618 Mbit/s instead of ~766 (TCP gets ~90% of cake's rate). At 700 the RTT crept up in one round of three, and at 730 in all three. To check a node, saturate its upload to a third-party server (several streams) and ping a peer meanwhile. If the ping rises, the buffer is at the node's own egress. Start a little below the rate that upload reached, and lower it until a download over the peer link no longer raises the peer's ping by more than a few ms. Leave it off where only the path to some places is slow: the setting caps all of the node's egress, its clients' downloads included. ru on dev sent 5.4 Gbit/s to a local server but only ~700 Mbit/s to fr, so shaping it would have capped its clients for nothing. The playbook loads `sch_cake`, and fails on a kernel without it. The router container keeps the qdisc in place, sets it again after a reboot, and removes it when the setting goes back to `0`.
- `awg_tcp_redirect.enabled` (default `true`) — hands AWG client TCP to a sing-box `redirect` inbound through nftables REDIRECT. It then terminates in the kernel with TSO/GRO instead of crossing the TUN packet by packet, using ~20% less CPU per bit on a single-vCPU node. UDP and DNS stay on the TUN. Set it to `false` on a host to keep TCP on the TUN too.
- `kernel_cmdline_extra` (default `[spec_rstack_overflow=off, spectre_v2=off]`) — kernel boot parameters, written to `/etc/default/grub.d` on every node. Some hosts hide the CPU features cheap mitigations need (`/sys/devices/system/cpu/vulnerabilities/spec_rstack_overflow` reports `Safe RET, no microcode`). On a single-vCPU node that fallback costs ~22% more CPU per bit and much of the upload speed. The nodes run only Wormhole's own containers, so the default trades in-guest isolation for faster kernel networking. Set `[]` on a host to keep the distribution defaults. Hosts without `update-grub` are skipped with a warning. After provisioning, the playbook reboots a node only when its kernel parameters actually change. That means a configured parameter isn't running yet, or one the playbook added earlier was removed from the list and is still running. It skips the reboot, with a warning, if GRUB's next boot wouldn't apply the change. It goes one node at a time, nodes reached through an SSH jump before the jump hosts themselves, and waits for each node's tunnel routes before moving on. Any failure stops the remaining reboots. Set `kernel_cmdline_reboot: false` to only print a reminder.

### Port forwarding

A port forward opens ports on a node and DNATs them to an AmneziaWG device, typically a router with a LAN host listening behind it (a torrent client behind CGNAT, say). Each entry goes under the host that opens the port:

```yaml
ru:
  port_forwards:
    - user: andrei
      device: slate # an AWG device of that user
      policy: direct # required: the device's direct (auto/direct) or full (strict/full) key
      ports: [51413] # same port on the device; ranges like '6881-6889' work too
      # protocols: [tcp, udp] # default
      # via: ru               # node the device's tunnel enters; default: this host
      # exit: fr              # that key's exit; required when the via node has several peers
```

- **One hop** (`via` is this host): the DNAT goes straight to the device's tunnel IP on `awg-in`.
- **Two hops** (`via` is another node): this node reaches the device over a [node link](#node-links) to the node its tunnel enters. Any mix works at the same time, for example ru forwarding to a device on ru, fr forwarding to that same device through ru, and ru forwarding to a device that enters fr.
- A forwarded port reaches one tunnel of the device, not the device itself. Each entry, exit and policy combination is its own key with its own address (auto and direct share one, strict and full another), and a node sends a port to exactly one address. The device has to stay connected through the tunnel the forward names: it enters `via`, it exits through `exit`, and it uses the **direct** or **full** config. Auto and strict carry a split `AllowedIPs`, so the client drops packets from peers outside it. If the device switches to another exit or policy, change the forward to match and redeploy. Opening the same port on several nodes is fine, but they all lead to that one tunnel, and peers only learn the addresses its traffic leaves from (its entry and its exit). With a ru→fr key, for example, an nl forward still works, but no tracker or peer will ever announce nl.
- Replies leave the way the connection came in: out this node's WAN for one hop, back over the link for two. Peers keep their real source addresses (nothing is SNATed); torrent clients refuse many connections from one address. While a link is down, traffic for it is dropped rather than sent out a WAN.
- Only AmneziaWG devices can be targets. WireGuard and VLESS clients end inside sing-box and have no kernel address.
- Outbound traffic doesn't change, so the node a tracker sees is decided by the usual routing: `direct` and unmatched destinations leave from the entry node; `include` destinations, and everything under the full policy, from the exit peer. Put the forward on the node the tracker shows. The playbook warns when a forward's node is neither the device's entry nor its exit.
- On the router, forward the same port from the tunnel's firewall zone to the LAN host, and make sure the router sends that host's replies back through the tunnel. A device-based VPN policy does; a domain-based one may send them out the ISP instead.
- The playbook refuses ports that overlap another forward or one of the node's own (ssh, AmneziaWG, WireGuard, the peer-link inbounds it runs, VLESS, the TCP redirect, node links), and reserves forwarded and link ports from the kernel's ephemeral range (`net.ipv4.ip_local_reserved_ports`) so no local socket takes them.
- On single-vCPU dev nodes a forward moved 512 Mbit/s over one hop and 414 Mbit/s over two, with the entry node about half busy either way. Cap a seeding client's upload so it leaves room for everyone else on the node.

### Node links

Node links are point-to-point AmneziaWG interfaces (`link-<peer>`) between pairs of nodes: a routed path that two-hop port forwards use, and that later features (advertised subnets, access between users' networks, AWG as an inter-node transport) can reuse. A pair gets a link when a port forward needs it, or when either host lists the other:

```yaml
fr:
  links: [ru] # keep a link even when no feature needs it
```

- `scripts/assign_vpn_addresses.mjs links` gives each pair a /31 from `awg_link.pool` (`172.19.128.0/17`), one UDP port from `awg_link.port_base` that both ends listen on, and an id used as its fwmark, routing table and rule preference. Both ends use the group `awg` obfuscation; the playbook fails if they differ.
- A link carries arbitrary source addresses (`AllowedIPs = 0.0.0.0/0`, `Table = off`), so each pair needs its own interface. Links run in their own container, `amneziawg-link`, so adding or removing one never restarts client tunnels.
- The router container keeps the links' rules and routes from `router/routing`, rendered per node: per link, `fwmark <id> lookup <id>` and a table with a default route over the link and a fail-closed `unreachable` behind it. It removes wormhole-managed rules and routes that are no longer listed.
- Link ports are not 443. Dev links from ru to fr and nl came up without trouble; if TSPU starts blocking them, move `awg_link.port_base`.

## 🗂️ Structure

```
rules/
  profiles/
    ru.json                     # include / direct / always_direct on ru nodes
    non-ru.json                 # include / direct / always_direct on non-ru nodes
  domain/
    ru/                         # Russian services (non-ru include; ru always_direct)
    international/              # international (ru include)
      social/
  cidr/
    sources.json                # upstream fetch map for CIDR JSON
    international/              # same tree as domain/; CIDR-only sets live here too
      social/
  paths/
    {entry}-{exit}.txt                 # GL.iNet VPN catch (include domains + CIDRs)
    {entry}-{exit}-always-direct.txt   # GL.iNet ISP-only (do not send through VPN)

scripts/
  compose_rules.mjs             # profile → include/direct/hop/always_direct; writes sing-box JSON
  cidr.mjs                      # CIDR parsing, exact merging, lossy route compression
  compare_route_costs.mjs       # routes left and space added at each route_cost
  assign_vpn_addresses.mjs      # deterministic AWG/WG subnets, FakeIP slices, node links; saved client IPs
  port_forwards.mjs             # validate port forwards, resolve them to device tunnel IPs
  pack_user_configs.mjs         # AES-256 zip per user config tree
  check_site.mjs                # client-vantage miniooni probe
  extract_rules_to_txt.mjs      # flatten paths to GL.iNet include + always-direct txt
  update_cidr_rules.mjs         # fetch + compress CIDR JSON from sources.json
  discover_ssh_paths.mjs        # controller SSH path discovery (direct + jumps)

ansible/
  site.yml                      # Full provisioning playbook
  bootstrap.yml                 # One-time SSH key setup
  discover-ssh.yml              # Probe hosts and inject SSH jump args
  bootstrap-round.yml           # Password prompt + key upload (one pass)
  tasks/                        # Shared bootstrap / discover task lists
  inventories.example/          # Template — copy to inventories/<name>
    hosts.local.yml
    group_vars/all/
      user_devices.yml          # Name → devices map
      vars.yml                  # Per-deployment config
      vault.yml                 # Secrets (encrypted after setup)
  inventories/<name>/           # Live inventories (gitignored)
  local/<name>/                 # Generated artifacts
    client-ips.json             # Saved client tunnel IPs (see VPN subnets)
    configs/{user}/{device}/    # Client configs and per-user AES-256 zips
    keys/                       # Server and client private keys
    rulesets/{host}/            # Compiled profile / include / direct / always_direct rule-sets
  roles/wormhole/
    tasks/main.yml              # Installs Docker, TLS certs, deploys sing-box
    tasks/assign-vpn-subnets.yml # Localhost Node allocator for AWG/WG and FakeIP
    tasks/assign-client-ips.yml # Client profile matrix and saved client IPs, once per play
    tasks/prune-client-configs.yml # Remove client configs a run no longer renders
    tasks/expand-vpn-users.yml  # user_devices × users → vpn_clients
    tasks/compose-rules.yml     # Localhost Node compose for this host
    tasks/links.yml             # Node link pairs, allocation, link keys
    tasks/port-forwards.yml     # Resolve this host's port forwards
    tasks/reboot.yml            # Serial reboot when kernel parameters are pending
    templates/sing-box/         # Jinja2 config template
```

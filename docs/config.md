# princo.yaml reference

[← README](../README.md) · [Deployment guide](deployment.md)

Start from [one node](../examples/minimal/princo.yaml), [a reverse tunnel](../examples/tunnels/princo.yaml)
or the [full fleet](../testdata/fleet/princo.yaml). Examples below are
fragments unless they start with `princo: v1`. Validate without decrypting
secrets: `princo -c princo.yaml plan --node nl`.

## File structure

Each file needs `princo: v1`. Unknown fields are errors. Names of nodes,
users, proxies, exits and groups use lowercase letters, digits, `-` and
`_`, starting and ending with a letter or digit.

| Task | Sections |
| --- | --- |
| Define servers | [defaults](#defaults), [nodes](#nodesname), [engines](#engines), [certificates](#certificates) |
| Choose where traffic leaves | [exits](#exits), [proxies](#proxies), [WARP](#warp), [reverse tunnels](#tunnels) |
| Grant access | [users](#usersname), [secret paths](#secret-values), [storage](#secrets), [several files](#several-files) |
| Build profiles | [client](#client), [groups](#clientgroupsname), [selectors](#node-selectors), [relay](#relay), [subscription](#subscription) |
| Route traffic | [rules](#rules), [rule data](#rule_data), [DNS](#dns) |
| Check health | [monitor](#monitor), [notifications](#notify), [checks](#checks) |

By default servers use sing-box and exit directly. **Set `client.final`
to a group** to proxy unmatched client traffic.

## Secret values

Fields marked *secret* can be omitted: princo then looks up their conventional
paths in the secret store. Keep credentials in the store so the fleet config
can be shared without exposing them.

| Path | Value |
| --- | --- |
| `users/<user>` | the user's UUID |
| `proxies/<name>/{username,password}` | the provider's credentials for a [proxy](#proxies) with `auth: true` |
| `nodes/<node>/reality` | the node's Reality private key |
| `shared/hysteria2_obfs` | the Hysteria2 obfuscation password, shared by nodes with `obfs` |
| `nodes/<node>/warp/{private_key,ipv4,ipv6}` | the node's WARP account |
| `nodes/<node>/frp/<upstream>` | shared secret for one [reverse tunnel](#tunnels) |
| `nodes/<node>/chain` | the secret for hops to a node's primary exit |
| `nodes/<node>/chains/<upstream>/<exit>` | the secret for a [named exit on another node](#chaining-to-an-exit) |
| `nodes/<node>/api` | sing-box API secret for `stats: true` or WARP [monitoring](#monitor) |
| `nodes/<node>/monitor` | the UUID a node sends its reports with through the nodes of a channel's [`via`](#notify) |
| `monitor/<channel>/token`, `monitor/<channel>/chat` | the bot and the chat of a Telegram channel of [`monitor`](#monitor) |
| `monitor/<channel>/url` | the URL of a webhook channel of [`monitor`](#monitor) |

`princo secret gen` fills in missing UUIDs, Reality keys, API and tunnel
secrets and Hysteria2 passwords. Supply WARP, proxy, DNS provider and
notification credentials yourself.

Override a field's path with e.g. `private_key: !secret shared/reality`.
Path segments use letters, digits, `-` and `_`. Map paths to files under
[secrets](#secrets). Literal credentials expose them in the config.

## `defaults`

Every node inherits these; a node's own value wins.

| Field | Default | Description |
| --- | --- | --- |
| `engine` | `sing-box` | what the nodes run: `sing-box` or `xray` (see [Engines](#engines)) |
| `acme_email` | — | the email ACME certificates are registered with |
| `protocols.reality` | — | default `server_name`, `target`, `short_id` of `reality` blocks, and the values of their `transports` |
| `protocols.hysteria2` | — | default `masquerade`, `obfs`, `obfs_password` of `hysteria2` blocks |
| `exits.default` | `direct` | inherited [primary exit](#exits); named exits belong to individual nodes |
| `dns` | — | see [DNS](#dns); a node's block replaces the default block |
| `rules` | — | see [Rules](#rules); a node's `rules`, even empty, replace them |
| `log` | `warn` | the engine's log level: `debug`, `info`, `warn`, `error` or `none` |
| `stats` | `false` | report connections to [`princo stats`](deployment.md#watching-who-connects) (sing-box only); its API's secret is at `nodes/<node>/api` |

A block in `defaults.protocols` supplies values but does not enable a
protocol. Enable it under the node's `protocols`, even with an empty
block (`hysteria2: {}`). The same goes for `reality.transports`.

## `nodes.<name>`

| Field | Description |
| --- | --- |
| `address` | the host name or IP apps connect to; required for `reality` and `hysteria2` |
| `protocols.reality` | serve [VLESS-Reality](#reality) over TCP 443, by its transports |
| `protocols.hysteria2` | serve [Hysteria2](#hysteria2) over UDP 443 |
| `protocols.naive` | serve [NaiveProxy](#naive) over TCP 443 |
| `exits` | [primary and named exits](#exits) on the same listeners |
| `tunnels` | [reverse tunnels](#tunnels) for specific hops to other nodes |
| `warp` | the WARP account for any exit through WARP (*secret* fields) |
| `tags` | labels client groups select nodes by |
| `ipv6` | defaults to `true`; set `false` when the node has no IPv6, so the client refuses IPv6 destinations and AAAA answers for traffic routed through it; for the user's own network see [`client`](#client) |
| `passthrough` | other TLS sites on 443: `host: target` (see below) |
| `dns`, `rules`, `engine`, `acme_email`, `log`, `stats` | override `defaults` |
| `ssh` | `user@host` or a `~/.ssh/config` Host that `princo deploy` connects to |

A node needs at least one protocol. All of them share port 443: Reality
and Naive over TCP, Hysteria2 over UDP.

### `reality`

| Field | Description |
| --- | --- |
| `server_name` | a real HTTPS site the node imitates, e.g. `www.microsoft.com`; pick one reachable from the node |
| `target` | `host:port` of the site that takes the handshakes of whoever isn't a client; `<server_name>:443` by default |
| `short_id` | hex, up to 16 characters (`openssl rand -hex 4`) |
| `public_key` | set by `princo secret gen nodes/<node>/reality`, or from `sing-box generate reality-keypair` or `xray x25519` (its `Password`) |
| `private_key` | *secret*, `nodes/<node>/reality` |
| `transports` | how VLESS travels inside Reality: `tcp` alone by default (see [below](#transports)) |

To serve your own site to unauthenticated connections, set `server_name`
to its domain and `target` to a separate HTTPS listener such as
`127.0.0.1:8443`. It needs a matching certificate, TLS 1.3 and X25519;
HTTP/2 is recommended. Do not route that name elsewhere via `passthrough`
or point the target back at Reality, even through a DNS alias. princo checks
addresses without resolving names.

#### `transports`

Set `protocols.reality.transports` to a mapping, e.g.
`{ tcp: {}, xhttp: { path: /f7Kq2m } }` on Xray. Only listed transports
are enabled. Write `tcp: {}`, not `tcp:`.

| Transport | Fields | Description |
| --- | --- | --- |
| `tcp` | — | VLESS on the TLS stream itself, with the XTLS Vision flow; what a node serves without `transports` |
| `grpc` | `service_name` (required) | VLESS in gRPC streams over HTTP/2, many connections in one; no Vision. The name uses letters, digits, `.`, `_`, `~`, `-` |
| `xhttp` | `path` (required), `mode` (`auto`) | VLESS in HTTP requests; no Vision. `path` is like `/f7Kq2m`, each `/`-separated segment of letters, digits, `.`, `_`, `~`, `-`; `mode` is how apps carry the upload: `auto`, `packet-up`, `stream-up` or `stream-one` |

See [engine support](#engines). Chains, relays and monitor reports choose
the first shared transport in order: TCP, gRPC, XHTTP. Each has a share
link, but sing-box profiles omit XHTTP. If a user's only nodes in a group
are unsupported, configure a [fallback](#clientgroupsname).

### `hysteria2`

| Field | Description |
| --- | --- |
| `masquerade` | without `obfs`: the site served to probes; defaults to `https://<reality.server_name>`, required when Reality is absent and no default is set |
| `obfs` | `salamander` or `gecko` to obfuscate the traffic; `none` by default, or to turn off a default. Gecko is experimental, and few apps besides recent sing-box and Hysteria clients support it |
| `obfs_password` | with `obfs`: *secret*, `shared/hysteria2_obfs` |

Use either `masquerade` (HTTP/3) or `obfs`, never both. Only defaults
matching the chosen mode apply. Hysteria2 needs a domain in `address`
and a matching [certificate](#certificates).

### `naive`

| Field | Description |
| --- | --- |
| `domain` | the domain Naive is served on; needs a [certificate](#certificates) and a DNS record pointing at the node |

### `exits`

`exits.default` applies to every user of the node. It inherits
`defaults.exits.default` or `direct`. A named exit needs `via` and `users`:
`all` or a nonempty list of that node's users. Only named exits take `users`.

| Destination | Traffic leaves through |
| --- | --- |
| `direct` | This node |
| `warp` | This node's [WARP account](#warp) |
| `proxy:home` | An [external gateway](#proxies) dialed directly, never via another exit |
| `fr` or `fr:default` | The primary exit on `fr` |
| `fr:residential` | A named exit on `fr` |

#### Chaining to an exit

Clients can use any protocol on the entry. Each server hop requires a
compatible [Reality transport](#transports) on the next node. With the
[home proxy](#proxies) below and WARP on `fr`:

```yaml
nodes:
  fr:
    exits:
      default: direct
      warp: { via: warp, users: all }
      residential: { via: proxy:home, users: [alice] }
  de:
    tags: [entry]
    exits:
      france: { via: fr, users: all }
      france-warp: { via: fr:warp, users: all }
      france-home: { via: fr:residential, users: [alice] }

client:
  groups:
    proxy:
      nodes: tag:entry
      exits: [default, france, france-warp, france-home]
  final: proxy
```

Alice can select `de-reality · france-home` to reach `home` through `de`
and `fr`. The upstream authenticates the chain, not Alice.

- `users: all` allows transit without a direct login on the upstream.
  Explicit allowlists restrict transit too. princo checks every hop and
  rejects cycles through the same node and exit.
- Run `princo secret gen` for hop credentials. For paths to a named exit,
  login UUIDs depend on the hop secret, entry routes and authorized users,
  not list order. Changing access requires [updating both ends](deployment.md#rolling-out-chain-changes).

### `tunnels`

Use [FRP](https://github.com/fatedier/frp) when `nl` can dial `ru` but
`ru` cannot dial `nl`. Declare the link on the entry:

```yaml
nodes:
  ru:
    exits: { default: nl }
    tunnels:
      nl: { type: frp, listen_port: 7001 }
```

| Field | Meaning |
| --- | --- |
| `type` | Required: `frp` |
| `listen_port` | TCP on `ru`. [Allow only nl's source IP](deployment.md#reverse-tunnels), optionally [from DNS on NixOS](deployment.md#automatic-frp-firewall-on-nixos). |
| `local_port` | TCP on `127.0.0.1`. Never expose it. Default: stable hash of both names in 10000–29999. |

Ports on an entry must be distinct, 1024–65535 excluding 8443–8447.
Avoid local Reality and passthrough targets. Check `plan` under `frp`;
override `local_port` if occupied.

The tunnel changes **how a hop connects**, not which exit it uses. It
carries Reality chains, monitor reports and [client relays](#relay) to
the named upstream. At least one such use is required. For relay alone,
omit `exits`. Each link has a pinned TLS certificate and token. If it
fails, princo does not retry the public path; an automatic client group
can still select a different member.

See [two-node example](../examples/tunnels/princo.yaml), [engine compatibility](#engines)
and [rollout](deployment.md#reverse-tunnels).

### `proxies`

Define gateways at the top level. For `auth: true`, store credentials
with `princo secret set proxies/home/username` and
`princo secret set proxies/home/password`.

```yaml
proxies:
  home: { type: socks5, address: gateway.example.com:1080, auth: true }
```

| Field | Description |
| --- | --- |
| `type` | `http` (HTTP CONNECT), `https` (CONNECT over TLS) or `socks5` |
| `address` | gateway as `host:port`, e.g. `[2001:db8::1]:3128` |
| `auth` | `false` by default, e.g. if the provider allows the node's IP; `true` for username and password |
| `username`, `password` | *secret*, with `auth: true`; use `!secret` to override the conventional paths |
| `udp` | `false` by default; enable only if the SOCKS5 provider supports UDP ASSOCIATE |

Only `https` encrypts proxy authentication. Unsupported UDP (including
QUIC) is rejected; use DNS over HTTPS with TCP-only exits. This does not
restrict the client's protocol into the node. A failed gateway never
falls back to WARP or direct.

### Offering named exits

With the `home` proxy above and a [WARP account](#warp) on `nl`:

```yaml
nodes:
  nl:
    exits:
      default: direct
      warp: { via: warp, users: all }
      residential: { via: proxy:home, users: [alice] }

client:
  groups:
    proxy: { nodes: all, exits: [default, warp, residential] }
  final: proxy
```

Alice can choose all three exits. Bob gets only `default` and `warp`.
Groups control presentation, **not access**. Profiles and share links
contain authorized variants, not gateway credentials.

- Each user/exit login derives from the user UUID, node and exit name.
  `user rotate` revokes all variants after redeploy. `stats --user alice`
  includes `alice.residential`. Remove explicit references before `user remove`.
- Node `reject` and `sniff` rules apply to every exit. Node `direct` rules
  apply only to primary routes. Use `rules: []` to clear inherited rules,
  or retain only rejections.

### `warp`

Supply an existing WARP account under the [conventional paths](#secret-values):
`private_key` (WireGuard), `ipv4` and `ipv6`. Set `reserved: [12, 34, 56]`
if the account requires a three-byte client ID. `endpoint` defaults to
`engage.cloudflareclient.com:2408`. Alternative UDP ports include 500,
1701 and 4500. Bracket IPv6 hosts.

### `passthrough`

Forward TLS unchanged by server name, e.g.
`passthrough: { static.example.net: "203.0.113.7:443" }`. Use an IP,
not a DNS name. For a local HTTPS site use a separate listener such as
`127.0.0.1:8443`. See [sharing port 443](deployment.md#sharing-port-443).

## `users.<name>`

| Field | Description |
| --- | --- |
| `nodes` | node names the user may use, in the order their app lists them; all nodes when unset |
| `uuid` | *secret*, `users/<name>` |
| `client` | the user's own profile settings, merged over [`client`](#client) |

Per-user settings follow the [merge rules](#merge-rules). For example,
to enable automatic selection for one user in an existing `select` group:

```yaml
users:
  router:
    nodes: [fr, us]
    client:
      groups:
        select: { auto: true, default: auto }
```

[Manage users](#writing-secrets) · [Platform profiles](#platforms)

## `client`

The sing-box profile users import.

| Field | Description |
| --- | --- |
| `groups` | selectors in the app, in order (see below) |
| `dns` | the app's resolver, see [DNS](#dns) |
| `rules` | see [Rules](#rules) |
| `label` | what apps show for a node's protocol, `{node}-{protocol}` by default (see [below](#label)) |
| `final` | where unmatched traffic goes: a group or `direct` (the default) |
| `log` | the app's log level, as for nodes; `warn` by default |
| `ipv6` | whether the user's own network has IPv6, for traffic that leaves directly; unset, the app checks (see below) |

**IPv6.** By default the app checks the local interface for direct traffic.
Use `ipv6: false` for broken IPv6 or `true` to skip detection. For proxied
traffic the profile checks possible exit nodes, not transport-only hops.
One IPv4-only member limits the group. Where IPv6 is unavailable, the
client suppresses AAAA answers and rejects IPv6 destinations (except
private IPs). DNS sees domains before connections reveal IPs or ports,
so mixed rules can conservatively suppress IPv6.

**Logs.** sing-box `info` and `debug` log destinations. Client settings
propagate on subscription refresh. Lower the level after diagnosis.

### `label`

Use stable **member IDs** in group defaults: `fr/reality`,
`fr/reality-grpc`, `fr/hysteria2`, `fr/naive` or e.g.
`fr/reality:residential@ru` for a named exit via a relay.

`client.label` controls display names, not IDs. Include `{node}` and
`{protocol}`, optionally `{user}`. Example: `"{node} · {protocol}"`.
Names must be unique, including group names, `<group>-auto` and `direct`.
No control characters, surrounding spaces or `@` (reserved for relays).
Changing labels or transports can reset app selections.

### Node selectors

Client groups (`nodes`, `relay`), monitor checks (`from`, `to`) and
notification channels (`via`) use the same selectors:

| Value | Meaning |
| --- | --- |
| `all` | every node |
| `[nl, us]` | exactly these node names, not tags; a nonempty list without duplicates |
| `tag:europe` | nodes with `tags: [europe]` |
| `"!tag:domestic"` | nodes without that tag; quote the leading `!` in YAML |

A selector filters nodes, not their order. A user's `nodes` list still
determines profile order and permissions; it takes literal names only.
Leave it out to allow every node. Write `[nl]` to select the node or
`tag:nl` to select a tag. Bare names and unknown tags are errors, including
in negated selectors. A tag is matched literally after the first `tag:`.

When a user's final route, routing rule or DNS server refers to a group,
that user needs an accessible member or a fallback chain that leads to
one. To permit direct traffic instead, explicitly set `fallback: direct`.
An unused empty group is omitted from the profile.

### `client.groups.<name>`

| Field | Default | Description |
| --- | --- | --- |
| `nodes` | `all` | members matching a [node selector](#node-selectors) |
| `exits` | `[default]` | ordered [exits](#exits) per node. Inaccessible or absent entries are omitted. If a user has none in an explicit list, set a `fallback` or give them a different group. `auto` probes all included exits, which can cost traffic. |
| `relay` | — | nodes the members are also offered through, selected like `nodes` (see below) |
| `default` | `first`, or `auto` with `auto` | the preselected member: `first`, `auto`, `direct`, or a member's [ID](#label) such as `fr/reality`, of a node and a protocol the group offers; `direct` needs `include_direct`. Users who haven't got that node get `first` |
| `include_direct` | `false` | also offer `direct` |
| `auto` | `false` | add a member, `<group>-auto`, that tests the others and uses the fastest working one |
| `fallback` | — | a group or `direct` to use when the user has no members here |

#### `relay`

Offer a Reality connection through another node alongside the direct one:

```yaml
client:
  groups:
    abroad: { nodes: [fr], relay: [ru] }
  final: abroad
```

`fr-reality@ru` connects to `ru`, then authenticates the user on `fr`
inside that connection. Unlike a server chain, the relay cannot read the
inner stream. IPv6 follows `fr`. Both nodes must support Reality over TCP
or gRPC. Other protocols are offered directly only.

- **Access:** any user allowed on both nodes can relay, even if a group
  doesn't advertise it. `relay` does not add `ru` as a standalone member.
- **Without a tunnel:** `ru`'s rules and primary exit must allow `fr` on TCP 443.
- **With a [tunnel](#tunnels):** the entry authenticates a dedicated hop
  that can reach only the upstream's Reality listener. Republish profiles
  after adding, removing or changing the local port of a tunnel.

## Rules

A rule matches traffic and decides where it goes. The first matching rule
wins, except `sniff`, which inspects traffic and continues to the next rule.
For example, on a node:

```yaml
rules:
  - { match: [port:25, port:465], action: reject }
  - { action: sniff }
  - { match: [geosite:category-ru, geoip:ru], action: direct }
```

Both engines protect local services. On sing-box, chained and proxy
outbounds pass domains to the upstream, so IP rules on those paths only
see literal IP destinations. Direct exceptions still reject private
addresses. Xray checks private addresses before proxying but the gateway
can resolve names differently. Block private destinations at the gateway too.

Client rules can select a group, e.g.
`{ match: [geoip:ru], via: ru-select }`.

| Field | Description |
| --- | --- |
| `match` | conditions, any of which matches; required except for `sniff` |
| `action` | on nodes: `direct`, `reject` or `sniff` (detect the protocol and domain, then go on); in the client: `direct` or `reject` |
| `via` | client only, instead of `action`: send through a group |

Conditions are `kind:value`:

| Kind | Example |
| --- | --- |
| `geosite` | `geosite:category-ru`, a code of the [rule data](#rule_data); `geosite:google@cn` keeps its domains with the attribute `cn`, and several (`@a@b`) must all be there, as xray reads them |
| `geoip` | `geoip:ru`, a code of the [rule data](#rule_data) |
| `domain`, `domain_suffix`, `domain_keyword` | `domain_suffix:example.com` |
| `ip` | `ip:10.0.0.0/8`, or `ip:private` for private and loopback ranges |
| `port` | `port:443` |
| `network` | `network:udp` (`tcp`, `udp`, `icmp`) |
| `protocol` | `protocol:bittorrent` (`tls`, `http`, `quic`, `bittorrent`); on nodes, after a `sniff` rule |

For example, `{ match: [protocol:bittorrent], action: reject }` after
`sniff` blocks recognized BitTorrent, not encrypted or disguised traffic.

## `rule_data`

`rule_data: runetfreedom` selects the default preset for both datasets.
To mix sources use a mapping instead:

```yaml
rule_data:
  geoip: dbip
  geosite: https://example.org/geosite.dat
```

| Preset | geoip | geosite |
| --- | --- | --- |
| `runetfreedom` | [runetfreedom/russia-v2ray-rules-dat](https://github.com/runetfreedom/russia-v2ray-rules-dat) | the same |
| `loyalsoldier` | [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | the same |
| `v2fly` | [v2fly/geoip](https://github.com/v2fly/geoip) | [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) |
| `dbip` | [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) | — |

Custom URLs require HTTPS. Use `geosite.dat` and either `geoip.dat` or a
MaxMind `.mmdb` (optionally gzipped). Downloads must match a published
`.sha256sum` if present. princo builds only the codes in use: `.srs` for
sing-box and `.dat` for Xray. See [client downloads](#where-profiles-get-rule-sets)
and [NixOS data sources](deployment.md#nixos).

## DNS

For a node (`defaults.dns`, `nodes.<name>.dns`) or the client
(`client.dns`).

```yaml
dns:
  servers:
    quad9: { address: https://dns.quad9.net, resolver: bootstrap }
    bootstrap: { address: 9.9.9.9 }
  final: quad9
  default_resolver: bootstrap
  strategy: prefer_ipv4
```

| Field | Description |
| --- | --- |
| `servers.<name>.address` | `udp://`, `tcp://`, `tls://`, `quic://`, `https://` URL, or a bare IP (UDP) |
| `servers.<name>.resolver` | another server that resolves this one's host name |
| `servers.<name>.via` | client only: send queries through a group |
| `final` | the server for everything else; required |
| `default_resolver` | resolves the host names of DNS servers and outbounds; what users connect to goes through `final` and `rules` |
| `strategy` | `prefer_ipv4`, `prefer_ipv6`, `ipv4_only`, `ipv6_only` |
| `optimistic` | answer from an expired cache while refreshing |
| `rules` | `{ match: [...], server: <name> }`; domain conditions only |

A node queries its servers directly, not through its default exit: a stalled
WARP or upstream must not break the lookups the node itself needs, such as
the REALITY handshake target.

## Engines

| Protocol | sing-box | xray |
| --- | --- | --- |
| `reality` | yes | yes |
| `hysteria2` | yes | no |
| `naive` | yes | no |

| `reality` transport | sing-box | xray |
| --- | --- | --- |
| `tcp` | yes | yes |
| `grpc` | yes | yes, deprecated by Xray |
| `xhttp` | no | yes |
| several at once | no | `tcp` with `xhttp` |

Profiles always use sing-box. On Xray, DNS has no per-server `resolver`
or `tls://`, `network:icmp` is unsupported and `sniff` applies to the whole
inbound regardless of rule order.

**Reality interoperability:** sing-box 1.14.3 as dialer lacks a key share
required by Xray 26.9.9 and 26.10.21 listeners. For these combinations
use a sing-box listener. FRP cannot fix a failed Reality login.

## `subscription`

| Field | Description |
| --- | --- |
| `node` | the node that serves the site |
| `domains` | its domains; each needs a DNS record pointing at that node or a host forwarding to it, and a [certificate](#certificates). An entry is a name or `{ name, fetch }`; see [How apps reach the site](#how-apps-reach-the-site) |
| `rule_sets` | where the profiles get their rule sets, `{ url, fetch }`; see [Where profiles get rule sets](#where-profiles-get-rule-sets) |

`princo render --user alice --links` prints links for the first domain.
Each domain serves the following paths under a user-specific token.
**The URL grants access.** Rotating the user's UUID changes it.
Without a site, print individual share links with `princo render --user alice --uris`.

| Path | Serves |
| --- | --- |
| `/` | the share links, or the sing-box profile to sing-box apps |
| `/base64` | the share links, whatever the app |
| `/sing-box` | the sing-box profile for the apps |
| `/sing-box/<platform>` | the sing-box profile for a [platform](#platforms) |
| `/qr` | a page with the links as QR codes |

All domains work independently. Redeploy the subscription node after
changes to users or access.

### How apps reach the site

By default, profiles refresh through the proxy. A domain forwarded by
another fleet node via [passthrough](#passthrough) defaults to `direct`.
Use DNS-01 for forwarded names: TCP forwarding alone cannot answer HTTP-01.

```yaml
subscription:
  node: nl
  domains:
    - { name: static.example.net, fetch: direct }
    - subs.example.com
```

Set `fetch: direct` or `fetch: proxy` explicitly for outside relays, NAT or
other routes that automatic detection cannot verify. `plan` shows `fetch`
and the detected `relay`.

`direct` takes precedence over client rules, exposes the domain on the
local network and has no proxy fallback. Use a resolver that itself needs
no proxy. The profile prefers matching domain rules (not geosite), then
`final`, `default_resolver` or the first independent server. Without one,
DNS still depends on the proxy.

### Where profiles get rule sets

By default the subscription domain serves `/rules/<tag>.srs` from the
fleet's [rule data](#rule_data). Without a subscription, clients use
SagerNet's data, which may differ. Override with `subscription.rule_sets`:

| Field | Description |
| --- | --- |
| `url` | an HTTPS address outside the fleet the rule sets are published under, each as `<tag>.srs`; the site then serves none |
| `fetch` | `direct` or `proxy`; unset, `direct` from `url`, and from the site as its domain's `fetch` says |

`proxy` follows `client.final`. `direct` uses the DNS selection above.
For an external `url` such as `https://static.example.net/princo/`,
publish the files yourself **before** deploying:

```bash
princo rule-sets --node nl --client --out public
# Upload public/ to the configured URL.
princo rule-sets --node nl --check
```

SSH deploy checks availability, not contents. Keep files for clients
still on older profiles. Caches are keyed by URL; missing files can
prevent startup. `plan` lists names under `subscription.rule_sets`.

### Platforms

Use `princo render --user alice --platform linux` for sing-box running
as a Linux service. It enables nftables `auto_redirect`, including LAN
traffic on routers. Omit the flag for apps.

## `monitor`

Each node checks itself and reports changes, including recoveries. To
watch for regional blocks, run checks from a node on the relevant network:

```yaml
monitor:
  notify:
    ops: { type: telegram }   # the bot and the chat from the secrets
  reach:
    - from: tag:domestic          # nodes with this tag check that they reach the others
  interval: 2m
```

| Field | Default | Description |
| --- | --- | --- |
| `notify` | — | required: the [channels](#notify) to report to, by a name of your choosing |
| `reach` | — | [which nodes check that they reach which](#reach) |
| `interval` | `2m` | how often a node runs its checks; a minute at least |
| `confirm` | `2` | how many runs in a row must find a check changed before it is reported; `1` reports at once, a lost packet included |
| `certificate_days` | `14` | how many days before a certificate expires to report it |

### `notify`

Channels retry independently on the next run. A changed chat or URL
receives current failures. See [setup and diagnostics](deployment.md#monitoring).

| Channel | Settings |
| --- | --- |
| `type: telegram` | `token` and `chat` (ID or `@channel`) use [secret paths](#secret-values). `api` defaults to `https://api.telegram.org`; use HTTPS for overrides. |
| `type: webhook` | `url` is a secret. POST must return 2xx. |
| Both | Optional `via`: a [selector](#node-selectors) for nodes that can contact the channel directly. |

With `via: "!tag:domestic"`, selected nodes send directly. Other nodes try
up to three compatible Reality peers, preferring healthy routes. Reports
use `nodes/<node>/monitor` and the engine's local SOCKS proxy on 8447.
The peer sends directly regardless of its primary exit. A node without
a working engine cannot report through peers; use reciprocal reach checks.

Webhook JSON includes a human-readable report and one object per change:

```json
{
  "node": "ru",
  "text": "princo node ru\n🔴 Can't reach node us: connecting to 203.0.113.7:443: timed out",
  "changes": [
    {
      "check": "reach/us",
      "down": true,
      "detail": "connecting to 203.0.113.7:443: timed out",
      "text": "🔴 Can't reach node us: connecting to 203.0.113.7:443: timed out"
    }
  ]
}
```

### `reach`

Each rule takes [selectors](#node-selectors) `from` and `to` (default
`all`). Nodes skip themselves. Example: `{ from: tag:eu, to: "!tag:eu" }`.

### Checks

| Check ID | What a pass establishes |
| --- | --- |
| `engine` | `princo.service` is active |
| `certificate/<name>` | Enough days remain before expiry |
| `served/<server name>` | Naive or the subscription site presents the certificate on disk |
| `warp` | A request through WARP succeeded (sing-box only; needs API secret) |
| `reach/<node>` | Direct TCP 443 works, including TLS for Reality or Naive |
| `frp/<upstream>` | The entry's FRP service is active and the local forward answers TLS using the upstream server name |

Direct and FRP checks are independent. Neither verifies the peer's
identity, a VLESS login or end-to-end traffic. Hysteria2-only nodes
cannot be probed this way. An offline node cannot report itself.

## `certificates`

Hysteria2, Naive and subscription domains default to individual Let's
Encrypt certificates via HTTP-01 (TCP 80). Exact entries override wildcards.
Use DNS-01 for wildcards to avoid publishing individual names in
[Certificate Transparency](https://certificate.transparency.dev/) logs.

```yaml
certificates:
  wild:
    domains: [example.com, "*.example.com"]
    acme:
      dns: cloudflare
      env: { CLOUDFLARE_DNS_API_TOKEN: !secret certificates/cloudflare }
  subs:
    domains: [subs.example.com]
    file: {}          # certificates/subs/fullchain and certificates/subs/key
```

| Field | Description |
| --- | --- |
| `domains` | the domains it covers; `*.example.com` covers one label under `example.com`, not `example.com` itself or `a.b.example.com` |
| `acme` | each node that needs it issues it from Let's Encrypt and renews it: over HTTP-01, or with `dns` over DNS-01 |
| `acme.dns` | a [lego DNS provider](https://go-acme.github.io/lego/dns/), such as `cloudflare` or `route53`; wildcards need one |
| `acme.env` | the provider's credentials, as the environment variables lego's page for it lists; values may be `!secret`, each one line without `'` |
| `file` | a certificate issued elsewhere |
| `file.fullchain` | *secret*, `certificates/<name>/fullchain`: the certificate in PEM, followed by its chain |
| `file.key` | *secret*, `certificates/<name>/key`: its private key in PEM |

A domain can appear in only one explicit entry. Services sharing a
certificate reload it on renewal. Scope Cloudflare tokens to DNS edit
for the required zone. File certificates are checked against keys and
domains, not expiry; renew them yourself. Cloudflare Origin CA works
only behind Cloudflare, not for direct clients.

## `secrets`

Maps logical secret paths to storage locations: `sops:<file>` or
`age:<file>`, optionally followed by `#<key>`. File paths are relative to
the config file that defines the mapping.

The most specific match wins, regardless of order: an exact path takes
precedence over a wildcard pattern; among wildcard patterns, the longest
prefix wins. Unmatched paths use `secrets.age` next to the config file, or
next to the last file when [merging several files](#several-files).

```yaml
secrets:
  users/*: sops:../secrets/shared.yaml#vless_uuid_*
  shared/hysteria2_obfs: sops:../secrets/shared.yaml#hysteria2_obfs_password
  nodes/fr/*: sops:../secrets/fr.yaml
  nodes/fr/warp/*: sops:../secrets/warp.yaml  # wins over nodes/fr/* for these
```

`*` may only end a pattern; in the key it stands for what it matched.
Without a key, the key is what `*` matched (`nodes/fr/reality` →
`reality`), or the whole path for a pattern without `*`.

### Writing secrets

Age uses `~/.config/princo/key.txt` (override with `--key`) and
`.princo/recipients` or `recipients`. Your identity must be a recipient.
Writing sops stores requires `sops set` (3.11+).

| Command | Effect |
| --- | --- |
| `princo secret gen [path...]` | generate missing secrets, or the given ones; `--force` replaces existing values |
| `princo secret set <path>` | store a value read from a hidden prompt or the first line of stdin |
| `princo secret get <path>` | print the resolved value |
| `princo secret list [--check]` | list the secrets the config uses, where each is stored and which config file maps it; `--check` decrypts and fails on ones without a value |
| `princo user add <name> [--nodes a,b]` | add a user to `princo.yaml` and generate their UUID |
| `princo user rotate <name>` | replace the user's UUID; their subscription link changes with it |
| `princo user remove <name>` | remove the user from `princo.yaml` and delete their UUID |

`user add` and `user remove` require a block mapping for `users`.
Commands preserve comments and refuse unsafe edits.

### Host-side secret files

`--secrets-dir DIR` reads plaintext files such as `DIR/users/alice`.
Supply only `plan`'s `secrets[].file` paths. Subscription hosts also need
secrets for the profiles they serve. See [NixOS](deployment.md#nixos).

## Several files

Merge the [public](../testdata/split/public/princo.yaml) and
[private](../testdata/split/private%20repo/princo.yaml) examples in order:

```bash
princo -c testdata/split/public/princo.yaml -c "testdata/split/private repo/princo.yaml" plan --node fr
```

### Merge rules

Each file must declare `princo: v1` and use known fields. Fleet validation
runs after merging.

- Mappings merge recursively. Existing keys keep their order; new keys append.
- Lists and scalars replace earlier values. Null leaves them unchanged.
  To delete a key, remove it from every file.
- Anchors, aliases and `<<` resolve inside each file before merging.

### Secret locations

Mappings are relative to the file defining them. Replacing a pattern
changes its base directory; null preserves it. `plan` identifies the file
by its zero-based `source.config` index. Default age storage and recipients
are relative to the last file.

### Editing commands

- `user add` adds the user to the last config file.
- `user remove` removes the user from every file that defines them, dropping
  any `users:` section left empty.
- `secret gen` updates an existing Reality public key in the file that
  supplies its effective value. If the key is absent, it prints the public
  key for you to add. If a YAML merge key prevents a safe edit, generation
  stops before replacing the private key.
- `init` accepts only one config file.

On NixOS, pass the files as a list to
[`services.princo.config`](deployment.md#nixos).

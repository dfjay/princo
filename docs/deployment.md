# Deployment guide

[← README](../README.md) · [Configuration reference](config.md)

princo runs one fleet node per host. Deploy to Debian or Ubuntu with the CLI,
or use the NixOS module with your existing NixOS deployment workflow.

## Before deploying

- Point each domain that needs a certificate at the node: the Hysteria2
  `address`, Naive's `domain` and the subscription domains, when configured.
  A Reality-only node can use an IP address.
- Allow TCP 443 and, for Hysteria2, UDP 443 in any external firewall. Allow
  TCP 80 for HTTP-01 certificate issuance and renewal when the node has
  such certificates; DNS-01 and [`file`](config.md#certificates) ones
  don't need it.
- Make port 443 available. Other HTTPS sites on the same host can use
  [`passthrough`](#sharing-port-443).
- Check `princo plan --node <name>` for the node's ports, certificates, rule
  sets and required secrets. This command does not decrypt secrets.

## Debian and Ubuntu

The target needs systemd and SSH access as root or a user with passwordless
sudo. The deploy command uses system `ssh`, so your `~/.ssh/config`, SSH agent
and `known_hosts` apply. Supported engine architectures are amd64 and arm64.

Set an SSH target on the node:

```yaml
nodes:
  nl:
    ssh: root@nl.example.com
    # ...the node's address and protocols
```

Then deploy, or override the target for this invocation:

```bash
princo deploy --node nl
princo deploy --node nl --host admin@nl.example.com
```

### What a deploy does

1. Locks the host for this SSH deployment through cleanup. Checks the
   host-side bundle and monitor format (`princo host format`). Releases
   install a matching princo after verifying its signature with cosign.
   For a development build with an incompatible or missing host binary,
   supply the new package with `--princo-deb PATH`. An incompatible host
   cannot apply the bundle. This format is separate from the v1 YAML schema.
2. Installs nginx, its stream module and certbot when needed, and opens VPN
   and ACME ports if ufw is active. [Tunnel control ports](#reverse-tunnels)
   require your own rules. After apply, princo closes ports it opened that
   are no longer needed. Rules without its `princo` comment stay.
3. Installs the engine release pinned by this version of princo, verifying
   its SHA-256 checksum. Engine files go under
   `/usr/local/lib/princo/<engine>-<version>`.
4. Obtains missing TLS certificates: certbot over HTTP-01, and over DNS-01
   the lego release pinned by this version of princo, verified by its
   SHA-256 under `/usr/local/lib/princo-lego`. The certbot timer and
   `princo-lego.timer` renew them; a hook copies each to
   `/var/lib/princo/certs` and reloads whichever of the engine and nginx
   serve it. Certificates from
   [`file`](config.md#certificates) come with the node's files.
5. Applies the rendered files, rule sets, `princo.service` and nginx config,
   restarting or reloading services whose files changed.
6. With [`monitor`](config.md#monitor) in `princo.yaml`, enables
   `princo-monitor.timer`; see [Monitoring](#monitoring).

The engine runs as a dynamic user without access to other users' files. Its
config and certificates belong to root and the `princo-engine` group, which
only the engine joins; a certificate the subscription site alone serves is in
a directory only root enters, as nginx does. nginx doesn't log subscription requests, as their URLs
grant access.

The rendered files live in `/var/lib/princo/files`. Rule sets, in
`/var/lib/princo/rules`, are built from the fleet's
[`rule_data`](config.md#rule_data), which each deploy downloads anew and
checks against the SHA-256 published with it where there is one. To provide
the data locally, pass `--rule-sets DIR` with `geoip.dat` or `geoip.mmdb`,
and `geosite.dat`. `princo rule-sets` builds a node's rule sets alone.

With [`subscription.rule_sets.url`](config.md#where-profiles-get-rule-sets)
the client profiles' rule sets aren't the node's: publish them at that
address first. `princo deploy` refuses the node serving the subscription
while the address lacks one.

### Previewing changes and handling failures

On a host that already has princo installed:

```bash
princo deploy --node nl --dry-run
```

This connects to the host and reports changes to the managed files without
applying them. It requires secrets locally and may download rule sets. It
does not preview package installation or certificate issuance; for a new
host, inspect `princo plan` before the first deploy.

When applying a bundle, princo checks the engine config and `nginx -t` as
needed. If a check or service restart fails, or a restarted service stops
within the health-check window, it restores the previous managed files and
restarts the affected services on them. The previous engine release remains
available during this rollback. Package installation and certificate issuance
are outside the bundle rollback. Only one deploy runs on a host at a time.
xray config changes require a restart.

`princo host apply [--check]` is the lower-level command used by deploy.
It runs as root on the host and reads a bundle from stdin; ordinary usage
does not require calling it yourself.

### Rolling out chain changes

Deploys and rollbacks are per host, not fleet-wide. The subscription host
publishes profiles and links in the **same deploy** as its engine config.

Changing the entry routes or their effective user lists for a named upstream
exit changes the login UUIDs for the affected hops. Deploy **both ends**
of each changed hop from the same fleet config. Until they agree, the hop
rejects new connections for everyone using it, not just the removed user.
This also applies when upgrading from a version that used the stored UUID
directly for named exits.

- **Adding a [named exit](config.md#chaining-to-an-exit):** generate the
  credentials, then deploy upstreams, entry nodes and finally the subscription
  host. If an upstream also serves subscriptions, install the new, optional
  exit on the entry nodes first, keeping their existing routes unchanged.
  Deploy the combined upstream and site last so subscribers don't receive
  an account before the entry accepts it. If changing an active route too,
  stage the new exit separately before switching traffic.
- **Restricting access:** remove the user from all affected entry routes
  and upstream allowlists in the fleet config. Deploy and verify the
  receiving nodes first, then work back toward the entries. An updated
  receiver rejects the old UUID even if the entry is later rolled back.
  Verify that the remaining users can connect after both ends update.
  Nodes still running matching old configs can still forward traffic;
  do not roll back both ends to the old policy.
- **Rotating credentials:** rotating a user's UUID without changing route
  membership does not change hop UUIDs. Deploy the nodes that authenticate
  that user. To invalidate a hop independently of membership, rotate its
  secret (for example `princo secret gen --force nodes/de/chains/fr/residential`)
  and deploy both ends. This also prevents reuse if the old membership is
  later restored.

## NixOS

Add princo to your flake inputs:

```nix
inputs.princo.url = "github:dfjay/princo";
```

Import the module in the host configuration:

```nix
imports = [
  inputs.sops-nix.nixosModules.sops
  inputs.princo.nixosModules.default
];

services.princo = {
  enable = true;
  config = ./vpn/princo.yaml;
  node = "nl";
};

# Certificates come from Let's Encrypt, whose terms you accept here.
security.acme.acceptTerms = true;
```

This example assumes you already have sops-nix as an input and have configured
its decryption keys on the host. Map **every secret the node needs** to a sops
file in `princo.yaml`'s [`secrets:` block](config.md#secrets). The module uses
those mappings to declare sops-nix secrets.

Alternatively, provide files with agenix or another secret manager, omit the
sops-nix import, and set:

```nix
services.princo.secretsDir = "/run/princo-secrets";
```

Each logical secret path is a file under this directory, for example
`/run/princo-secrets/users/alice`. `princo plan --node nl` lists the required
paths and filenames. The quick start's local `secrets.age` store is not
automatically decrypted by the NixOS module.

Pass `config` as a Nix path, as above. Secret file references are relative
to its directory, so include the referenced encrypted files in the source
available to Nix.

To keep addresses, keys and users out of a public repository, put them in
a private flake input and pass both files to `config`. The private file
overrides the public one using the [merge rules](config.md#several-files):

```nix
# In flake.nix:
inputs.fleet = {
  url = "git+ssh://git@github.com/you/fleet";
  flake = false;
};

# In your NixOS module, with inputs passed as a module argument:
services.princo.config = [
  ./vpn/princo.yaml
  "${inputs.fleet}/princo.yaml"
];
```

Each file's secret references are relative to its own directory, so the
private repository can hold its sops files too.

Deploy through your usual tool: `nixos-rebuild --target-host`, colmena or
deploy-rs. The module:

- runs `princo plan` during evaluation to configure the firewall, nginx SNI
  multiplexer, ACME certificates through `security.acme` (with its
  `dnsProvider` for DNS-01) and subscription site. A certificate the engine
  and the site both serve belongs to the `princo-certs` group, which both
  join;
- renders the node's files into `/run/princo/files` on the host through
  `princo-render.service`, keeping decrypted secrets out of the Nix store;
- runs the engine through `princo.service` and checks its minimum required
  version.

With [`subscription.rule_sets.url`](config.md#where-profiles-get-rule-sets)
the module neither builds nor serves the client profiles' rule sets:
publish them before switching the node serving the subscription, and
check the address with `princo rule-sets --node <name> --check`.

The node's rule sets are built from the preset its `rule_data` names:
from nixpkgs, or for `runetfreedom` from princo's pin of its latest release,
updated weekly. Where `rule_data` is a URL, which Nix can't download without
a hash, give the data yourself, and the same on every node:

```nix
services.princo.ruleData.geosite = pkgs.fetchurl {
  url = "https://example.org/geosite.dat";
  hash = "sha256-...";
};
```

The engine and nixpkgs' rule data come from `services.princo.enginePkgs`. With
princo's flake that is its own nixpkgs input, nixos-unstable, which follows
engine releases more closely than a stable channel. Make it follow yours with
`inputs.princo.inputs.nixpkgs.follows`, or set `enginePkgs` or
`enginePackage` directly; a stable channel may carry an engine older than
princo needs.

### Evaluating from another platform

The plan uses import from derivation. By default, evaluating a system needs
a builder for the target host's platform. To run the plan on your deployment
machine instead, select its package set:

```nix
services.princo.planPkgs = inputs.nixpkgs.legacyPackages.aarch64-darwin;
```

## Reverse tunnels

For an [FRP hop](config.md#tunnels) from `ru` through `nl`, the network must
allow new TCP connections **from nl to ru** on the configured `listen_port`.
Reversing the connection cannot fix a block in both directions. Try one
pair before moving other routes.

Set a source-restricted rule on the entry for the upstream's actual
egress IP, in both host and provider firewalls. For example, after checking
that `princo-frps-nl.service` owns TCP 7001, with the example IP replaced:

```bash
sudo ufw allow proto tcp from 203.0.113.10 to any port 7001
```

Neither SSH deploy nor NixOS opens tunnel control ports to all sources.
On NixOS use a source-specific firewall rule or a private interface.
Never expose the local forwarding port. Remove your rule when retiring
the tunnel.

```bash
princo secret gen
princo plan --node ru
princo plan --node nl
princo deploy --node nl
princo deploy --node ru
```

Deploy both ends from the same config. The upstream retries while the
entry is being deployed. SSH deploy installs checksum-pinned FRP binaries
on nodes that need them and runs `frps verify` or `frpc verify` before
restarting services. Use systemd 247 or newer for service credentials.
On NixOS rebuild both hosts instead; the module uses `enginePkgs.frp`.
If using a client relay, redeploy the subscription host too, then refresh
the profiles. For a server chain alone, profiles need no change.

On the entry, inspect `systemctl status princo-frps-nl.service` and
`ss -ltn`: the loopback proxy port appears only after the client registers.
On the upstream check `systemctl status princo-frpc-ru.service`. A running
service alone does not prove connectivity. With [monitoring](#monitoring)
enabled, compare `frp/nl` with a direct `reach/nl` check on the entry,
then test traffic through the selected exit from a client.

To rotate the link secret use `princo secret gen --force nodes/ru/frp/nl`
and redeploy both ends; expect an interruption while they disagree.
To revert to ordinary forwarding, remove the link from `tunnels`, redeploy
both ends and refresh any relayed profiles. For a development build, use
a matching `--princo-deb` on both hosts so the host-side apply command
also handles stopping removed tunnel services.

## Sharing port 443

When protocols or HTTPS sites share TCP 443, princo configures an nginx
stream multiplexer that routes connections by TLS server name (SNI).
Hysteria2 uses UDP and bypasses it.

An existing HTTPS site must listen on a separate local port. Add its domain
and target to the node:

```yaml
passthrough:
  example.com: 127.0.0.1:8443
```

Configure that site's HTTPS listener on `127.0.0.1:8443`; the multiplexer
forwards TLS unchanged, so the site still handles its own certificate.
The NixOS module rejects nginx virtual hosts that also try to listen on 443.

Reality and Naive behind the multiplexer still see each client's own address,
in their logs and in [`princo stats`](#watching-who-connects), unless Reality
is over `grpc`, where an app can name another. sing-box no
longer reads the PROXY protocol, so nginx connects to them transparently: from
the client's address, to `127.0.0.1` or `::1` as the client's family. The
engine listens on both, bound to the loopback interface so nothing outside
reaches it. Replies to those addresses would leave through the network, so
`princo-loopback.service` adds policy routing that keeps them on loopback,
for Reality and likewise for Naive and IPv6:

```bash
ip route replace local 0.0.0.0/0 dev lo table 4430
ip rule add pref 4430 from 127.0.0.0/8 iif lo ipproto 6 sport 8444 lookup 4430
```

Table 4430 delivers everything locally. Only the engine's ports behind the
multiplexer, 8444 for Reality and 8445 for Naive, are affected. Sites, the
subscription site and passthrough targets see nginx's own address as
before: `127.0.0.1` on the node, its outgoing address elsewhere. nginx needs
`CAP_NET_RAW` to bind to the clients' addresses. Debian's nginx keeps it for
its workers, and the NixOS module grants it.

## Watching who connects

To see who uses a node, enable `stats` on it, generate its secret and deploy:

```yaml
nodes:
  nl:
    stats: true
```

```bash
princo secret gen
princo deploy --node nl
princo stats --node nl
```

```text
node nl: 12 connections open, and the last 1000 closed, the oldest from 2026-11-05 09:14:03
USER   OPEN  CONNECTIONS  ADDRESSES  UPLOAD   DOWNLOAD
alice  9     812          3          41.2 MiB  1.9 GiB
bob    3     200          1          2.1 MiB   88.4 MiB
```

By default, princo counts what sing-box remembers: the connections open now
and the last 1000 it closed. `--for 1h` watches the node that long and counts
only what happens meanwhile, traffic included. `--ips` lists each user's
addresses, and `--user` shows one user. Many addresses from different
networks at once suggest a shared subscription; rotate that user's UUID with
`princo user rotate <name>`, and deploy the nodes before handing out the new
links: until then they keep the old UUID. Over Reality's `grpc` transport an
app can name the address it comes from, as sing-box takes it from the
connection's `X-Forwarded-For` header when there is one: don't judge such a
node's users by their addresses.

sing-box's API reports the connections on `127.0.0.1:8446`, behind a secret
at `nodes/<node>/api`. `princo stats` reaches it over the node's `ssh:` with
`ssh -W`, so the SSH user needs port forwarding, not root. sing-box sends
each connection's destination along, over that SSH connection; princo skips
it, so the report says who connected and how much, never where users went.
Only sing-box nodes report connections.

## Monitoring

With [`monitor`](config.md#monitor) in `princo.yaml`, every node checks
itself and reports what changed to the channels of `monitor.notify`. For
Telegram, create a bot with [@BotFather](https://t.me/BotFather), add it to
the chat, and store its token and the chat's ID:

```yaml
monitor:
  notify:
    ops: { type: telegram }
  reach:
    - from: tag:domestic
```

```bash
princo secret set monitor/ops/token
princo secret set monitor/ops/chat
princo secret gen          # the engine API's secret, on nodes with WARP
princo deploy --node nl    # and every other node
```

Deploy every node: each one runs its own checks. On the host,
`princo-monitor.timer` runs `princo host monitor` at the interval, as a
deploy over SSH and the NixOS module both set up. The rendered
`monitor.json` holds the channels' secrets, so it is root's alone. The checks'
states are in `/var/lib/princo/monitor-state.json`; removing that file
starts them over. A deploy over SSH removes it once `monitor` is gone from
`princo.yaml`; under the NixOS module it stays.

To see what a node finds right now, without reporting it:

```console
# princo host monitor --dry-run
ok   engine
ok   certificate/nl.example.com: expires in 61 days, on 2027-01-12
FAIL warp: the test request got no answer
ok   reach/us
```

Under the NixOS module, pass the rendered file:
`princo host monitor --dry-run --config /run/princo/files/monitor.json`.
`journalctl -u princo-monitor` shows the same lines for every run, and a
run that couldn't reach a channel fails there.

A node that can't reach `api.telegram.org`, as may happen inside the
country you watch from, sends its reports through the nodes that can: set
the channel's [`via`](config.md#notify) to their tag, run
`princo secret gen` for the node's `nodes/<node>/monitor`, and deploy
every node, as the ones the reports leave through have to know that UUID.
The channel's `api`, pointed at a relay of the Bot API the node can reach,
does without the other nodes.

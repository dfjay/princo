# Deployment guide

[← README](../README.md) · [Configuration reference](config.md)

One node per host. Choose [SSH](#debian-and-ubuntu) or [NixOS](#nixos).
See also [chains](#rolling-out-chain-changes), [FRP](#reverse-tunnels),
[sharing 443](#sharing-port-443), [stats](#watching-who-connects) and
[monitoring](#monitoring).

## Before deploying

Run `princo plan --node nl` for ports, certificates, rule sets and secret
locations. It does not decrypt secrets. A Reality-only node can use an IP.
Point Hysteria2, Naive and subscription domains at their serving host.

| Inbound | When to allow it |
| --- | --- |
| TCP 443 | Reality, Naive, HTTPS and passthrough. Free the port first. |
| UDP 443 | Hysteria2 |
| TCP 80 | HTTP-01 issuance **and renewal**; not needed for [DNS-01 or file certificates](config.md#certificates) |
| FRP `listen_port` | Only from the upstream's egress IP. [Manual or automatic on NixOS](#reverse-tunnels). |

Check both host and provider firewalls. For [externally hosted client rule sets](config.md#where-profiles-get-rule-sets),
publish the files first and run `princo rule-sets --node nl --check`.

## Debian and Ubuntu

Requires systemd, amd64 or arm64, and root or passwordless sudo. System
SSH configuration, agent and known hosts apply.

```bash
princo deploy --node nl --host admin@nl.example.com
```

Set `nodes.nl.ssh` to the SSH target or alias to omit `--host`.

### What a deploy does

One SSH deployment holds the host lock from inspection through cleanup.

1. Check `princo host format`. Release builds install matching, signature-verified
   princo packages. For a development build and a missing or incompatible
   host binary, pass `--princo-deb PATH`. Apply and scheduled monitoring
   use the same verified executable path.
2. Install required packages and checksum-pinned binaries. With active UFW,
   open public ports and later remove obsolete rules marked `princo`.
3. Issue missing certificates. Certbot handles HTTP-01; `princo-lego.timer`
   handles DNS-01. Renewal hooks update `/var/lib/princo/certs` and reload
   the services using each certificate.
4. Apply the files and restart or reload affected units. The engine runs as
   a dynamic user. nginx disables subscription request logging.

Runtime files: `/var/lib/princo/files`. Rule sets: `/var/lib/princo/rules`.
Deploy downloads [rule data](config.md#rule_data) unless you supply
`--rule-sets DIR` with `geosite.dat` and `geoip.dat` or `geoip.mmdb`.
`princo render --node nl --out DIR` **replaces** DIR with sensitive runtime files.

### Previewing changes and handling failures

`princo deploy --node nl --dry-run` compares managed files over SSH.
It needs compatible princo on the host and local secrets, and may download
rule sets. It does not simulate package installs or certificate issuance.

If validation, restart, the initial health check or saving state fails,
princo attempts to restore managed files and services, including retired
units. The previous binary stays available until success. Packages and
certificate issuance are outside rollback. Xray config changes restart Xray.

After an interrupted deploy, rerun it with the desired configuration.
The next full apply reconciles newly created files and units. If princo
reports a timer without a unit inventory, deploy once with monitoring or
DNS-01 still configured, then remove it.

### Rolling out chain changes

Deployments are per host. For paths to a [named exit](config.md#chaining-to-an-exit),
changing entry routes or authorized users can change the login UUID of
every affected hop. **Update both ends from the same config.** Until they
agree, everyone sharing that hop loses access.

- **Add a route:** run `princo secret gen`. Deploy upstreams, entries, then
  the subscription host. If the upstream also publishes profiles, stage
  optional routes on the entries first. A site and its engine update together.
- **Revoke access:** update receivers first, then work back to the entries.
  Verify remaining users. Rolling back both ends restores the old policy.
- **Rotate credentials:** `princo user rotate alice` changes user logins and
  links, not hop secrets. To invalidate a hop independently, use e.g.
  `princo secret gen --force nodes/de/chains/fr/residential` and update both ends.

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

For sops-nix, configure host decryption keys and map every required
[secret](config.md#secrets) to sops. The module declares them automatically.
It does not decrypt the quick start's `secrets.age`. With agenix or another
manager, omit the sops-nix import and set:

```nix
services.princo.secretsDir = "/run/princo-secrets";
```

Provide [one file per logical path](config.md#host-side-secret-files), e.g.
`/run/princo-secrets/users/alice`. Keep plaintext out of the Nix store.

Pass the config as a path. Referenced encrypted files must be available to
Nix. To [merge public and private configs](config.md#several-files):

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

Deploy with your usual NixOS tool. Evaluation runs `princo plan` to configure
the firewall, nginx and `security.acme`. On the host, `princo-render.service`
writes `/run/princo/files` before `princo.service` starts the engine.

Rule data presets come from nixpkgs or princo's weekly `runetfreedom` pin.
For custom URLs, supply hashed data on every node:

```nix
services.princo.ruleData.geosite = pkgs.fetchurl {
  url = "https://example.org/geosite.dat";
  hash = "sha256-...";
};
```

`services.princo.enginePkgs` defaults to princo's nixpkgs input. It supplies
the engine, FRP and nixpkgs rule data. Override it or `enginePackage` if
needed; the module checks the engine's minimum version.

### Evaluating from another platform

The plan uses import from derivation. By default, evaluating a system needs
a builder for the target host's platform. To run the plan on your deployment
machine instead, select its package set:

```nix
services.princo.planPkgs = inputs.nixpkgs.legacyPackages.aarch64-darwin;
```

## Reverse tunnels

In the [two-node example](../examples/tunnels/princo.yaml), traffic exits
through `nl`, but **nl opens the TCP connection to ru**. Test this direction
first. SSH deployments require systemd 247+ for credentials. NixOS uses
`enginePkgs.frp`.

1. Generate the link secret and check both plans. With `ssh` set on both nodes, run
   the commands below. On NixOS replace the deploy commands with rebuilds. The upstream retries until connected.

   ```bash
   princo secret gen
   princo plan --node ru
   princo plan --node nl
   princo deploy --node nl
   princo deploy --node ru
   ```

2. On `ru`, verify `princo-frps-nl.service` owns TCP 7001 (`sudo ss -ltnp`).
   Allow **only nl's egress IP** in the provider and host firewalls. By
   default neither backend opens this port. On NixOS you can [automate the
   host rule](#automatic-frp-firewall-on-nixos). For UFW replace this example address:

   ```bash
   sudo ufw allow proto tcp from 203.0.113.10 to any port 7001
   ```

3. Check `princo-frpc-ru.service` on `nl`. On `ru`, the loopback `local_port`
   appears after registration. Never publish it. Compare [FRP and direct
   checks](config.md#checks), then test a real login through the exit.
   For [client relays](config.md#relay), republish and refresh profiles.

Rotate with `princo secret gen --force nodes/ru/frp/nl` and redeploy both
ends. Expect a brief interruption. To switch back, remove the link from
`tunnels`, redeploy both ends, remove the firewall rule and refresh relayed
profiles. Server chains alone need no client changes.

### Automatic FRP firewall on NixOS

On the entry (`ru`), replace the manual host rules for FRP with:

```nix
services.princo.frp.autoFirewall = true;
```

This selects the NixOS nftables firewall on hosts running `frps`. Check
for incompatible iptables `extraCommands` before switching. The module
rejects FRP ports already open in `allowedTCPPorts` or `allowedTCPPortRanges`,
including per-interface rules. Check custom rules and trusted interfaces
yourself. Provider firewalls remain manual. No `princo.yaml` change is needed.

Each `listen_port` admits new connections from the IPv4 and IPv6 addresses
of **its own** upstream (`nodes.nl.address` for TCP 7001). Use this only
if you trust the host resolver and these addresses match the upstream's
outgoing traffic. With a CDN, shared proxy or different NAT egress, keep
manual rules instead. FRP still verifies the link credentials.

The sets start empty on boot or firewall reload. By default
`princo-frp-firewall.timer` refreshes them every minute. Set
`services.princo.frp.firewallRefreshSeconds` to change the interval.
The updater divides one interval equally among the upstreams for lookups,
capped at ten seconds per upstream. A slow lookup cannot use the entire
five-interval lifetime of another upstream's rule.
A failed lookup removes that upstream from the next update; if the updater
stops, entries expire after five intervals (five minutes by default).
To refresh immediately, run `sudo systemctl start princo-frp-firewall.service`.

## Sharing port 443

nginx routes TCP by TLS server name (SNI). Hysteria2 uses UDP. Move
existing HTTPS sites off 443 and add [passthrough](config.md#passthrough)
targets; each site still terminates TLS and manages its own certificate.
NixOS rejects nginx virtual hosts that also bind 443.

Reality and Naive see client addresses via transparent proxying. nginx
needs `CAP_NET_RAW`; `princo-loopback.service` handles return traffic on
loopback ports 8444/8445 using routing table 4430. Ordinary HTTPS targets
see nginx's address.

## Watching who connects

On sing-box nodes set `stats: true`, run `princo secret gen` and redeploy.
Set `ssh` to an account with SSH forwarding (`ssh -W`); root isn't required.

```bash
princo stats --node nl
princo stats --node nl --for 1h --user alice --ips
```

The default report counts open connections and the last 1000 closed.
`--for` measures only the observation window. The API on `127.0.0.1:8446`
uses `nodes/<node>/api`. Destination data crosses SSH but isn't displayed.
**Do not rely on source IPs for gRPC:** clients can set `X-Forwarded-For`.

## Monitoring

Configure [monitor.notify](config.md#notify) and deploy every node.
For a Telegram channel named `ops`, add a [bot](https://t.me/BotFather)
to the chat, then run:

```bash
princo secret set monitor/ops/token
princo secret set monitor/ops/chat
princo secret gen
```

`princo-monitor.timer` runs the checks. To inspect without sending alerts,
run as root on the host:

```bash
princo host monitor --dry-run    # SSH deployment
princo host monitor --dry-run --config /run/princo/files/monitor.json  # NixOS
journalctl -u princo-monitor
```

Protect `monitor.json`: it contains channel credentials. Removing
`/var/lib/princo/monitor-state.json` resets alert history. SSH deployment
removes it when monitoring is disabled; NixOS retains it.

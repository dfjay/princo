# princo

**Your VPN fleet, in one YAML file.**

[![CI](https://github.com/dfjay/princo/actions/workflows/ci.yml/badge.svg)](https://github.com/dfjay/princo/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dfjay/princo)](https://github.com/dfjay/princo/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Describe servers, users and routes in `princo.yaml`. princo generates sing-box
or Xray server configs, sing-box client profiles, share links and QR pages.
Deploy over SSH to Debian or Ubuntu, or use the NixOS module.

[Quick start](#quick-start) · [Configuration](docs/config.md) ·
[Deployment](docs/deployment.md) · [Contributing](docs/development.md)

> **Alpha:** the `v1` schema can change between releases. Use the examples
> shipped with your version and review the [changelog](CHANGELOG.md).

| Example | What it shows |
| --- | --- |
| [One node](examples/minimal/princo.yaml) | Reality and Hysteria2 on port 443, two users and a subscription |
| [Reverse tunnel](examples/tunnels/princo.yaml) | An exit that connects back to the entry over FRP |
| [Fleet](testdata/fleet/princo.yaml) | Both engines, WARP, DNS, client groups and monitoring |

Use [named exits](docs/config.md#offering-named-exits) to offer different
routes on one server without sharing upstream credentials.

## Install

Download a binary or a `.deb` / `.rpm` package from
[Releases](https://github.com/dfjay/princo/releases). Release archives support
Linux (amd64, arm64) and macOS (Apple Silicon), and include shell completions.
Releases also provide checksums, a Sigstore signature bundle and SPDX SBOMs.

Or install with Go (see [go.mod](go.mod) for the required version):

```bash
go install github.com/dfjay/princo/cmd/princo@latest
princo --help
```

With Nix, run the CLI directly:

```bash
nix run github:dfjay/princo -- --help
```

## Quick start

Start locally with one sing-box node. For deployment you need a Debian or
Ubuntu host with root or passwordless sudo over SSH. Point two domains at
it and allow TCP 80/443 and UDP 443. For NixOS use the
[module guide](docs/deployment.md#nixos).

### 1. Create your fleet

```bash
mkdir my-vpn && cd my-vpn
princo init
```

This creates the [example fleet](examples/minimal/princo.yaml) with fresh
keys for `nl`, `alice` and `bob`. Secrets are encrypted in `secrets.age`.
Back up the age identity (`~/.config/princo/key.txt`) outside the repository.

Edit `princo.yaml`:

- Set `defaults.acme_email` to your email.
- Replace `nl.example.com` and `subs.example.com` with your domains.
- Choose a [Reality server name](docs/config.md#reality): an HTTPS site
  reachable from the node. It need not be your domain.

### 2. Inspect and deploy

```bash
princo plan --node nl          # host requirements; no secret decryption
princo deploy --node nl --host root@nl.example.com
```

Replace the SSH host above. The first deploy installs the software, obtains
certificates and starts the node. [Deployment details](docs/deployment.md#debian-and-ubuntu).

### 3. Connect a client

```bash
princo render --user alice --links
```

Treat the output as a password. Import **Universal** in your VPN app or
open the **QR page** on another device. sing-box apps 1.14+ get the full
profile with groups and routing. Other apps get individual share links.
XHTTP needs an Xray client; for a Linux service use the **linux** profile.

## Everyday commands

| Task | Command |
| --- | --- |
| Add a user | `princo user add carol --nodes nl` |
| Generate missing secrets after editing | `princo secret gen` |
| Check secret availability | `princo secret list --check` |
| Inspect a client or server config | `princo render --user alice` or `princo render --node nl` |
| Preview changes on an existing host | `princo deploy --node nl --dry-run` (set `ssh` on the node first) |

Rendered configs contain credentials. Redeploy affected nodes and the
subscription host after changes. See [user and secret commands](docs/config.md#writing-secrets),
[several config files](docs/config.md#several-files) or `princo <command> --help`.

## Contributing

Bug reports, documentation improvements and pull requests are welcome.
For a bug, include your princo version, the command you ran and a minimal
config with credentials removed in a
[GitHub issue](https://github.com/dfjay/princo/issues).

To work on the code, start with the [development guide](docs/development.md).

Licensed under the [MIT License](LICENSE).

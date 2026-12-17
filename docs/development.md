# Development guide

[← README](../README.md) · [Configuration reference](config.md)

## Local setup

Clone the repository and enter the development shell:

```bash
git clone https://github.com/dfjay/princo.git
cd princo
nix develop
```

The shell includes Go, just, linters, sing-box, Xray, FRP, age, sops and
release tools. With direnv, run `direnv allow` instead. Without Nix use
the [required Go toolchain](../go.mod):

```bash
go build ./cmd/princo
go test ./...
```

## Checks

| Command | Purpose |
| --- | --- |
| `just test` | Run `go test ./...` |
| `just lint` | Check gofmt, go vet and golangci-lint |
| `just check` | Run lint, unit tests and `nix flake check`, including the NixOS VM test |
| `just golden` | Update golden engine configs and deploy bundles after intentional changes |
| `just vendor-hash` | Update `nix/package.nix` after dependency changes |
| `just snapshot` | Build a local release snapshot in `dist/` |

With the binaries in `PATH`, tests also run `sing-box check`, `xray run -test`
and `frps verify`, `frpc verify`. The NixOS test connects two VMs over FRP; macOS
requires a Linux builder.

**Only on a throwaway Debian or Ubuntu host** with princo installed:
`just e2e user@host` changes packages and services.

## Project structure

| Path | Responsibility |
| --- | --- |
| `cmd/princo/` | CLI entrypoint |
| `internal/cli/` | Cobra commands |
| `internal/config/` | Strict YAML decoding of `princo.yaml` |
| `internal/fleet/` | Resolved model, defaults, secrets and validation |
| `internal/engine/` | Engine interface and sing-box / xray renderers |
| `internal/host/` | Node runtime files and host requirements plan |
| `internal/deploy/` | SSH deployment, engine versions and provisioning templates |
| `internal/bundle/` | Applying managed files, service checks and rollback |
| `internal/subscription/` | Share links and the subscription site |
| `internal/monitor/` | The checks a node runs on itself and its reports to Telegram or a webhook |
| `internal/secrets/` | age, sops and directory-backed secrets |
| `nix/` | Package, NixOS module and VM tests |
| `testdata/` | Fixture fleet, golden configs and deploy bundles |
| `examples/` | User-facing fleet examples |

## Dependencies and engine updates

After changing Go dependencies run `just vendor-hash`. For pinned tools:

1. Generate checksums: `just engine-digests frp 0.72.1` (or `sing-box`, `xray`, `lego`).
2. Update the version and hashes in [engines.go](../internal/deploy/engines.go),
   [frp.go](../internal/deploy/frp.go) or [lego.go](../internal/deploy/lego.go).
3. Review golden diffs before running `just golden`. The
   [engines workflow](../.github/workflows/engines.yml) checks the pinned
   engines and FRP as well as nixos-unstable.

`bundle.Format` is the SSH host contract, separate from YAML `v1`. Bump it
when an older host would misapply a bundle or misread monitor settings.

## Releases

[release-please](https://github.com/googleapis/release-please) maintains a release
PR from conventional commits on `main`, updating `internal/version/VERSION`
and `CHANGELOG.md`. Merging it creates the `vX.Y.Z` tag and GitHub release.
GoReleaser attaches archives, `.deb` and `.rpm` packages, completions,
checksums, the signature bundle and SBOMs.

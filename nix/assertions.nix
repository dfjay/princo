# Reject an nginx listener on 443, an outdated engine and an FRP port
# already open to all sources on one interface.
{
  self,
  nixpkgs,
  pkgs,
}:

let
  inherit (pkgs) lib;
  node = nixpkgs.lib.nixosSystem {
    system = lib.replaceStrings [ "darwin" ] [ "linux" ] pkgs.stdenv.hostPlatform.system;
    modules = [
      self.nixosModules.default
      {
        services.princo = {
          enable = true;
          config = [
            ../testdata/fleet/princo.yaml
            (pkgs.writeText "frp-conflict.yaml" ''
              princo: v1
              nodes:
                de:
                  tunnels:
                    us: { type: frp, listen_port: 7001 }
            '')
          ];
          frp.autoFirewall = true;
          node = "de";
          secretsDir = "/run/princo-secrets";
          planPkgs = pkgs;
          # Only its version is read.
          enginePackage = pkgs.sing-box.overrideAttrs {
            version = "1.14.0-rc.1";
            __intentionallyOverridingVersion = true;
          };
        };
        networking.firewall.interfaces.eth1.allowedTCPPortRanges = [
          {
            from = 7000;
            to = 7002;
          }
        ];
        security.acme.acceptTerms = true;
        services.nginx.virtualHosts."blog.example.com" = {
          forceSSL = true;
          enableACME = true;
        };
        boot.loader.grub.enable = false;
        fileSystems."/" = {
          device = "none";
          fsType = "tmpfs";
        };
        system.stateVersion = "26.05";
      }
    ];
  };
  failed = map (a: a.message) (lib.filter (a: !a.assertion) node.config.assertions);
  expect =
    what:
    lib.assertMsg (lib.any (lib.hasInfix what) failed) "expected a failed assertion naming ${what}, got: ${builtins.toJSON failed}";
in
assert expect "blog.example.com";
assert expect "sing-box 1.14.0 or newer";
assert expect "TCP 7001 is already open";
assert lib.assertMsg (
  lib.length failed == 3
) "expected three failed assertions, got: ${builtins.toJSON failed}";
pkgs.runCommand "princo-module-assertions" { } "touch $out"

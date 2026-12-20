# Allow new connections to each frps port only from its upstream's addresses.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.princo;
  firewall = config.networking.firewall;
  table = config.networking.nftables.tables."nixos-fw";
  interval = cfg.frp.firewallRefreshSeconds;
  expiry = "${toString (5 * interval)}s";
  servers = lib.filter (s: s.binary == "frps") (cfg.plan.frp or [ ]);
  # OnUnitInactiveSec already costs one interval. Share one more between
  # all serial lookups, leaving three for timer jitter and the nft commit.
  lookupSeconds = lib.min 10 (1.0 * interval / lib.length servers);

  # These NixOS accept rules precede extraInputRules.
  opensPort =
    port: rules:
    lib.elem port rules.allowedTCPPorts
    || lib.any (r: r.from <= port && port <= r.to) rules.allowedTCPPortRanges;
in
{
  options.services.princo.frp.autoFirewall = lib.mkEnableOption ''
    source-specific FRP firewall rules on the entry. This selects the NixOS
    nftables firewall. Use only when each upstream's address resolves to its
    egress IPs
  '';

  options.services.princo.frp.firewallRefreshSeconds = lib.mkOption {
    type = lib.types.ints.positive;
    default = 60;
    description = "Seconds between FRP firewall refreshes. Entries expire after five intervals without an update.";
  };

  config = lib.mkIf (cfg.enable && cfg.frp.autoFirewall && servers != [ ]) {
    networking.nftables.enable = lib.mkDefault true;
    assertions = [
      {
        assertion =
          firewall.enable
          && firewall.backend == "nftables"
          && config.networking.nftables.enable
          && table.enable;
        message = "services.princo.frp.autoFirewall requires the NixOS nftables firewall.";
      }
    ]
    ++ map (s: {
      assertion = !lib.any (opensPort s.listen_port) ([ firewall ] ++ lib.attrValues firewall.interfaces);
      message = "services.princo.frp.autoFirewall: TCP ${toString s.listen_port} is already open via allowedTCPPorts or allowedTCPPortRanges. Remove that rule to restrict access to the FRP upstream.";
    }) servers;

    # Declare the sets before input-allow references them. Empty on boot and
    # firewall reload; expire stale grants even if the updater stops running.
    networking.nftables.tables."nixos-fw".content = lib.mkBefore ''
      set princo_frp4 { type ipv4_addr . inet_service; flags timeout; timeout ${expiry}; }
      set princo_frp6 { type ipv6_addr . inet_service; flags timeout; timeout ${expiry}; }
    '';
    networking.firewall.extraInputRules = ''
      ip saddr . tcp dport @princo_frp4 accept
      ip6 saddr . tcp dport @princo_frp6 accept
    '';

    systemd.services.princo-frp-firewall = {
      description = "Refresh princo FRP source addresses";
      # The timer paces this oneshot. At 1s, normal refreshes can exceed
      # systemd's default burst limit and prevent further renewals.
      startLimitIntervalSec = lib.mkDefault 0;
      wants = [ "network-online.target" ];
      after = [
        "network-online.target"
        "nftables.service"
      ];
      path = [
        pkgs.getent
        pkgs.gawk
        firewall.package
      ];
      serviceConfig = {
        Type = "oneshot";
        CapabilityBoundingSet = "CAP_NET_ADMIN";
        ProtectHome = true;
        ProtectSystem = "strict";
        NoNewPrivileges = true;
      };
      # Only numeric getent output reaches nft. A failed lookup omits that
      # upstream, not the others. Commit both families in one transaction.
      script = ''
        set -o pipefail
        table=${lib.escapeShellArg "${table.family} ${table.name}"}
        resolve() {
          local port=$1 host=$2 records
          if ! records=$(timeout --signal=KILL ${toString lookupSeconds}s getent -- ahosts "$host"); then
            echo "Cannot resolve FRP upstream $host for TCP $port" >&2
            return 0
          fi
          awk -v table="$table" -v port="$port" '
            $2 == "STREAM" && $1 ~ /^([0-9.]+|[[:xdigit:]]*:[[:xdigit:].:]+)$/ && !seen[$1]++ {
              set = index($1, ":") ? "princo_frp6" : "princo_frp4"
              print "add element", table, set, "{", $1, ".", port, "}"
            }
          ' <<< "$records"
        }
        {
          echo "flush set $table princo_frp4"
          echo "flush set $table princo_frp6"
          ${lib.concatMapStringsSep "\n" (
            s: "resolve ${toString s.listen_port} ${lib.escapeShellArg s.upstream_address}"
          ) servers}
        } | nft -f -
      '';
    };
    systemd.timers.princo-frp-firewall = {
      description = "Refresh princo FRP firewall rules every ${toString interval} seconds";
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnActiveSec = "1s";
        OnUnitInactiveSec = "${toString interval}s";
        AccuracySec = "1s";
      };
    };
  };
}

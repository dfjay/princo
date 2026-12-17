# Runs one node of a princo fleet on NixOS.
#
# At build time `princo plan` says what the node needs around its files:
# ports, the SNI multiplexer, certificates, rule sets and secrets. The module
# turns that into firewall rules, an nginx stream map, ACME certificates and
# sops-nix secrets. On the host, princo-render.service renders the node's
# files from the decrypted secrets, and princo.service runs the node's engine
# (engines.nix) on them; no secret reaches the Nix store. With `monitor:` in
# princo.yaml, princo-monitor.timer has the node check itself.
{
  config,
  lib,
  pkgs,
  options,
  ...
}:

let
  cfg = config.services.princo;
  configArgs = lib.concatMap (c: [
    "--config"
    "${c}"
  ]) cfg.config;

  # The plan is read at evaluation, so princo runs where the system is
  # evaluated, not where it runs.
  planPrinco =
    if cfg.planPkgs.stdenv.hostPlatform.system == pkgs.stdenv.hostPlatform.system then
      cfg.package
    else
      cfg.planPkgs.callPackage ./package.nix { };
  plan = lib.importJSON (
    cfg.planPkgs.runCommand "princo-plan-${cfg.node}" { } ''
      ${lib.getExe planPrinco} ${lib.escapeShellArgs configArgs} plan --node ${lib.escapeShellArg cfg.node} > $out
    ''
  );

  engines = import ./engines.nix {
    inherit lib;
    pkgs = cfg.enginePkgs;
  };
  engine =
    engines.${plan.engine}
      or (throw "services.princo: node ${cfg.node} uses engine ${plan.engine}, which the module can't run yet (nix/engines.nix).");

  # Where princo-render writes the node's files.
  outDir = "/run/princo/files";
  # Absent from the plan JSON when the node has none.
  site = plan.subscription or null;
  mux = plan.mux or null;
  monitor = plan.monitor or null;
  siteRoot = "${outDir}/${site.root}";

  useSops = cfg.secretsDir == null;
  secretsDir = if useSops then "/run/secrets/princo" else cfg.secretsDir;
  sopsFormat =
    file:
    if lib.hasSuffix ".json" file then
      "json"
    else if lib.hasSuffix ".env" file then
      "dotenv"
    else if lib.hasSuffix ".ini" file then
      "ini"
    else
      "yaml";
  notSops = lib.filter (s: s.source.type != "sops") plan.secrets;

  # A preset's rule data: a nixpkgs file or a pinned URL, as the plan says
  # (internal/fleet/rule-presets.json).
  presetData =
    kind:
    let
      source = plan.rule_data.${kind};
      nix = source.nix or null;
    in
    if nix == null then
      throw "services.princo: rule_data.${kind} in princo.yaml is ${source.url}, which Nix can't download without a hash; set services.princo.ruleData.${kind}."
    else if nix ? package then
      "${cfg.enginePkgs.${nix.package}}/${nix.path}"
    else
      pkgs.fetchurl { inherit (nix) url hash; };
  # The client profiles' rule sets are the site's to serve unless they are
  # published elsewhere (subscription.rule_sets.url).
  servesRuleSets = site != null && !(site.rule_sets ? url);
  needs =
    kind:
    lib.any (lib.hasPrefix kind) (plan.rule_sets ++ lib.optionals servesRuleSets site.rule_sets.files);
  ruleData = pkgs.linkFarm "princo-rule-data" (
    map
      (kind: {
        name = kind;
        path = cfg.ruleData.${kind};
      })
      (
        lib.filter needs [
          "geoip"
          "geosite"
        ]
      )
  );
  ruleSetDir = pkgs.runCommand "princo-rule-sets-${cfg.node}" { } ''
    ${lib.getExe cfg.package} ${lib.escapeShellArgs configArgs} rule-sets --node ${lib.escapeShellArg cfg.node} \
      --from ${ruleData} --out $out
  '';
  # From ACME (http, dns) or, rendered from secrets, princo-render (file).
  certs = plan.certificates;
  bySource = source: lib.filter (c: c.source == source) certs;
  acmeCerts = lib.filter (c: c.source != "file") certs;
  certUnits = map (c: "acme-${c.name}.service") acmeCerts;
  certNamed = name: lib.findFirst (c: c.name == name) null certs;
  # Who serves a certificate reads it and loads it anew when it changes.
  serves = consumer: c: lib.elem consumer c.consumers;
  shared = c: serves "engine" c && serves "web" c;
  # The engine and nginx both join sharedGroup; neither gets the other's
  # own files with it.
  sharedGroup = "princo-certs";
  certGroup =
    c:
    if shared c then
      sharedGroup
    else if serves "web" c then
      config.services.nginx.group
    else
      "princo-engine";
  certServices =
    c:
    lib.optional (serves "engine" c) "princo.service" ++ lib.optional (serves "web" c) "nginx.service";
  anyShared = lib.any shared certs;
  # The site's domains: each a server of its own, with its own files.
  siteDomains = if site == null then [ ] else site.domains;
  siteNames = map (d: d.name) siteDomains;
  siteCerts = map (d: certNamed d.certificate) siteDomains;
  # The HTTP-01 domains no server of the site answers the challenges of.
  engineHTTPDomains = lib.subtractLists siteNames (lib.concatMap (c: c.domains) (bySource "http"));
  # What the site's server for domain serves.
  siteServer = domain: {
    # Subscription URLs grant access: no log records their requests.
    extraConfig = ''
      access_log off;
      log_not_found off;
      add_header X-Robots-Tag "noindex, nofollow" always;
    '';
    # /<token>/sing-box is the apps' profile,
    # /<token>/sing-box/<platform> a platform's.
    locations."~ ^/([a-f0-9]+)/sing-box(/[a-z]+)?$".extraConfig = ''
      default_type application/json;
      try_files /$1/sing-box$2/config =404;
    '';
    locations."~ ^/([a-f0-9]+)/qr$".extraConfig = ''
      default_type text/html;
      try_files /$1/index.html =404;
    '';
    # The client profiles' rule sets, the node's own. Store
    # paths share an mtime, so the apps download them whole.
    locations."~ ^/rules/([^/]+\\.srs)$" = lib.mkIf servesRuleSets {
      extraConfig = ''
        alias /var/lib/princo/rules/$1;
        default_type application/octet-stream;
        etag off;
        if_modified_since off;
      '';
    };
    # Named capture: the `if` regex below would reset $1.
    locations."~ ^/(?<token>[a-f0-9]+)/?$".extraConfig = ''
      # sing-box apps send "SFx (sing-box ...)": give them the
      # profile so the universal link works there too.
      if ($http_user_agent ~ "^SF[A-Z] \(sing-box") {
        rewrite ^ /$token/sing-box last;
      }
      default_type text/plain;
      # add_header here drops the server's.
      add_header X-Robots-Tag "noindex, nofollow" always;
      add_header profile-update-interval "24";
      add_header profile-title "${domain}";
      add_header profile-web-page-url "https://${domain}/$token/qr";
      try_files /$token/base64 =404;
    '';
    # The share links, whatever the app.
    locations."~ ^/(?<token>[a-f0-9]+)/base64$".extraConfig = ''
      default_type text/plain;
      add_header X-Robots-Tag "noindex, nofollow" always;
      add_header profile-update-interval "24";
      add_header profile-title "${domain}";
      add_header profile-web-page-url "https://${domain}/$token/qr";
      try_files /$token/base64 =404;
    '';
  };
  renderedCert = name: "${outDir}/certificates/${name}";
  # engine.CertDir: a directory per certificate.
  certLinks = pkgs.linkFarm "princo-certs-${cfg.node}" (
    map (c: {
      inherit (c) name;
      path = if c.source == "file" then renderedCert c.name else "/var/lib/acme/${c.name}";
    }) certs
  );
  acmeWebroot = "/var/lib/acme/acme-challenge";

  needsNginx = mux != null || site != null || bySource "http" != [ ];
  http = [
    {
      addr = "0.0.0.0";
      port = 80;
    }
    {
      addr = "[::]";
      port = 80;
    }
  ];
  # The TCP ports an nginx virtual host listens on, the way the nginx module
  # works them out.
  vhostPorts =
    vhost:
    let
      nginx = config.services.nginx;
      hasSSL = vhost.onlySSL || vhost.addSSL || vhost.forceSSL;
      orDefault = v: d: if v == null then d else v;
      tcp = lines: lib.filter (l: !lib.hasPrefix "unix:" (l.addr or "")) lines;
      defaultPorts =
        line:
        lib.optional ((hasSSL || vhost.rejectSSL) && orDefault (line.ssl or null) true) (
          orDefault (line.port or null) nginx.defaultSSLListenPort
        )
        ++ lib.optional (!vhost.onlySSL && !(orDefault (line.ssl or null) false)) (
          orDefault (line.port or null) nginx.defaultHTTPListenPort
        );
    in
    if vhost.listen != [ ] then
      map (l: orDefault l.port 80) (tcp vhost.listen)
    else
      lib.concatMap defaultPorts (
        if nginx.defaultListen != [ ] then tcp nginx.defaultListen else [ { } ]
      );
  # The multiplexer connects to the engine from the clients' addresses, at
  # 127.0.0.1 or ::1 as the client's family; elsewhere, as nginx.
  loopback = if mux == null then null else mux.loopback or null;
  muxRoutes =
    mux.routes ++ lib.optional (mux.default or null != null) (mux.default // { sni = "default"; });
  muxTarget =
    r: if r.engine_port or 0 != 0 then "$princo_loopback:${toString r.engine_port}" else r.target;
  muxBind = r: if r.engine_port or 0 != 0 then "$remote_addr" else ''""'';
  # Its policy routing: the engine's replies to those addresses go back to
  # nginx over loopback, not out to the network.
  ip = "${pkgs.iproute2}/bin/ip";
  table = toString loopback.table;
  # TCP is ipproto 6: a name would need /etc/protocols.
  loopbackRules = lib.concatMap (port: [
    "${ip} rule add pref ${table} from 127.0.0.0/8 iif lo ipproto 6 sport ${toString port} lookup ${table}"
    "${ip} -6 rule add pref ${table} from ::1 iif lo ipproto 6 sport ${toString port} lookup ${table}"
  ]) loopback.ports;
  # Only princo's rules and routes, whatever else uses the number.
  clearLoopback = pkgs.writeShellScript "princo-loopback-clear" ''
    while ${ip} rule del pref ${table} iif lo ipproto 6 lookup ${table} 2>/dev/null; do :; done
    while ${ip} -6 rule del pref ${table} iif lo ipproto 6 lookup ${table} 2>/dev/null; do :; done
    ${ip} route del local 0.0.0.0/0 dev lo table ${table} 2>/dev/null
    ${ip} -6 route del local ::/0 dev lo table ${table} 2>/dev/null
    true
  '';

  # Other virtual hosts on the multiplexer's port would take it from it.
  muxConflicts = lib.optionals (mux != null) (
    lib.attrNames (
      lib.filterAttrs (_: v: lib.elem mux.port (vhostPorts v)) config.services.nginx.virtualHosts
    )
  );

  # Nix orders 1.14.0-rc.1 after 1.14.0; the engines, before it.
  engineNewEnough =
    let
      v = cfg.enginePackage.version;
      release = lib.head (lib.splitString "-" v);
    in
    if release == v then
      lib.versionAtLeast v plan.engine_min_version
    else
      lib.versionOlder plan.engine_min_version release;

  parseAddr =
    addr:
    let
      m = builtins.match "(.*):([0-9]+)" addr;
    in
    {
      addr = builtins.elemAt m 0;
      port = lib.toInt (builtins.elemAt m 1);
    };
in
{
  options.services.princo = {
    enable = lib.mkEnableOption "a node of a princo VPN fleet";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "princo built with the host's nixpkgs";
      description = "The princo package.";
    };

    config = lib.mkOption {
      type = with lib.types; coercedTo path lib.toList (nonEmptyListOf path);
      example = lib.literalExpression ''[ ./vpn/princo.yaml "''${inputs.fleet}/princo.yaml" ]'';
      description = ''
        The fleet's princo.yaml, or several merged in order as repeated
        `princo --config` merges them: mappings key by key, anything else
        replaced by later files. Secret files each names are relative to
        its own directory, so pass Nix paths or strings into the store, and
        one file can sit in a private repository beside its secrets.
      '';
    };

    node = lib.mkOption {
      type = lib.types.str;
      example = "fr";
      description = "The node of the fleet this host runs.";
    };

    secretsDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/agenix/princo";
      description = ''
        Directory holding the node's secrets, one file per secret path
        (users/alice, nodes/fr/reality, ...). When null, the module has
        sops-nix decrypt them from the sops files princo.yaml's `secrets:`
        block names, which needs sops-nix imported.
      '';
    };

    enginePkgs = lib.mkOption {
      type = lib.types.pkgs;
      default = pkgs;
      defaultText = lib.literalExpression "princo's nixpkgs input with its flake, else pkgs";
      example = lib.literalExpression "inputs.nixpkgs-unstable.legacyPackages.x86_64-linux";
      description = ''
        The nixpkgs the engine and its rule sets come from. princo's flake
        sets its own nixpkgs input, nixos-unstable, which follows engine
        releases more closely than a stable channel.
      '';
    };

    enginePackage = lib.mkOption {
      type = lib.types.package;
      default = engine.package;
      defaultText = lib.literalExpression "the package of the node's engine from enginePkgs, e.g. enginePkgs.sing-box";
      description = "The package of the engine the node runs.";
    };

    planPkgs = lib.mkOption {
      type = lib.types.pkgs;
      default = pkgs;
      defaultText = lib.literalExpression "pkgs";
      example = lib.literalExpression "inputs.nixpkgs.legacyPackages.aarch64-darwin";
      description = ''
        The nixpkgs `princo plan` runs with while the system is evaluated
        (import from derivation). By default that's the host's, which needs
        a builder for the host's platform even just to evaluate; set it to
        the packages of the machine you deploy from to plan there.
      '';
    };

    ruleData = lib.genAttrs [ "geoip" "geosite" ] (
      kind:
      lib.mkOption {
        type = lib.types.path;
        default = presetData kind;
        defaultText = lib.literalMD "the ${kind} data of the preset princo.yaml's `rule_data` names";
        example = lib.literalExpression ''pkgs.fetchurl { url = "https://example.org/${kind}.dat"; hash = "..."; }'';
        description = ''
          The fleet's ${kind} data the node's rule sets are built from:
          ${lib.optionalString (kind == "geoip") "a geoip.dat, or a MaxMind-format .mmdb, maybe gzipped"}${
            lib.optionalString (kind == "geosite") "a geosite.dat"
          }.
          Needed where `rule_data` in princo.yaml is a URL. Every node of
          the fleet must use the same, or clients and nodes may disagree
          on where traffic goes.
        '';
      }
    );

    plan = lib.mkOption {
      type = lib.types.attrs;
      readOnly = true;
      description = "The node's plan from `princo plan`, for inspection.";
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        services.princo.plan = plan;

        assertions = [
          {
            assertion = muxConflicts == [ ];
            message = ''
              services.princo: these nginx virtual hosts listen on port ${toString mux.port}, which node ${cfg.node}'s multiplexer owns:
                ${lib.concatStringsSep "\n  " muxConflicts}
              Have them listen on 127.0.0.1:8443 and route their domains there with `passthrough:` in princo.yaml.
            '';
          }
          {
            assertion = engineNewEnough;
            message = "services.princo: node ${cfg.node}'s config needs ${plan.engine} ${plan.engine_min_version} or newer; services.princo.enginePackage is ${cfg.enginePackage.version}.";
          }
          {
            assertion = !useSops || options ? sops;
            message = "services.princo: import sops-nix, or set services.princo.secretsDir.";
          }
          {
            assertion = !useSops || notSops == [ ];
            message = ''
              services.princo: these secrets of node ${cfg.node} aren't in sops files, so sops-nix can't provide them:
                ${lib.concatMapStringsSep "\n  " (s: "${s.path} (${s.source.type}:${s.source.file})") notSops}
              Map them to sops files in princo.yaml's secrets: block, or set services.princo.secretsDir.
            '';
          }
        ];

        # May read the engine's config and certificates.
        users.groups.princo-engine = { };
        users.groups.${sharedGroup} = lib.mkIf anyShared { };

        networking.firewall = {
          # Control ports require an explicit source ACL, not a public rule.
          allowedTCPPorts =
            lib.subtractLists (map (s: s.listen_port) (
              lib.filter (s: s.binary == "frps") (plan.frp or [ ])
            )) plan.tcp_ports
            ++ lib.optional (bySource "http" != [ ]) 80;
          allowedUDPPorts = plan.udp_ports;
        };

        # The paths the rendered config refers to.
        systemd.tmpfiles.rules = [
          "d /var/lib/princo 0755 root root -"
          "L+ /var/lib/princo/rules - - - - ${ruleSetDir}"
          "L+ /var/lib/princo/certs - - - - ${certLinks}"
        ];

        systemd.services.princo-render = {
          description = "Render princo files of node ${cfg.node}";
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            RuntimeDirectory = "princo";
            RuntimeDirectoryPreserve = true;
            UMask = "0027";
            ExecStart = lib.escapeShellArgs (
              [ (lib.getExe cfg.package) ]
              ++ configArgs
              ++ [
                "--secrets-dir"
                secretsDir
                "render"
                "--node"
                cfg.node
                "--out"
                outDir
              ]
            );
            # The engine reads its config and certificates, nginx the site
            # and its; the rest stays root's.
            ExecStartPost = [
              "${pkgs.coreutils}/bin/chgrp princo-engine ${outDir} ${outDir}/${plan.config}"
            ]
            ++ lib.optionals (site != null) [
              "${pkgs.coreutils}/bin/chmod 0751 ${outDir}"
              "${pkgs.coreutils}/bin/chgrp -R ${config.services.nginx.group} ${siteRoot}"
            ]
            ++ lib.optional (bySource "file" != [ ]) "${pkgs.coreutils}/bin/chmod 0751 ${outDir}/certificates"
            ++ map (c: "${pkgs.coreutils}/bin/chgrp -R ${certGroup c} ${renderedCert c.name}") (bySource "file")
            # The engine restarts with princo-render; nginx needs a reload.
            ++ lib.optional (lib.any (c: c.source == "file")
              siteCerts
            ) "${config.systemd.package}/bin/systemctl --no-block try-reload-or-restart nginx.service";
          };
        };

        systemd.services.princo =
          let
            caps = [
              "CAP_NET_ADMIN"
              "CAP_NET_BIND_SERVICE"
              "CAP_NET_RAW"
            ];
          in
          {
            description = "princo node ${cfg.node} (${plan.engine})";
            wantedBy = [ "multi-user.target" ];
            requires = [ "princo-render.service" ];
            # Restarts with princo-render, so new files take effect.
            partOf = [ "princo-render.service" ];
            wants = [ "network-online.target" ] ++ certUnits;
            after = [
              "network-online.target"
              "princo-render.service"
            ]
            ++ certUnits;
            inherit (engine) environment;
            serviceConfig = {
              ExecStart = lib.escapeShellArgs (
                engine.command {
                  package = cfg.enginePackage;
                  config = "${outDir}/${plan.config}";
                  stateDir = "/var/lib/princo-${plan.engine}";
                }
              );
              ExecReload = lib.mkIf engine.reloads "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
              DynamicUser = true;
              SupplementaryGroups = [ "princo-engine" ] ++ lib.optional anyShared sharedGroup;
              StateDirectory = "princo-${plan.engine}";
              StateDirectoryMode = "0700";
              AmbientCapabilities = caps;
              CapabilityBoundingSet = caps;
              Restart = "on-failure";
              RestartSec = "10s";
              RestartPreventExitStatus = lib.mkIf (engine ? configError) engine.configError;
              LimitNOFILE = "infinity";
              ProtectClock = true;
              ProtectControlGroups = true;
              ProtectHostname = true;
              ProtectKernelLogs = true;
              ProtectKernelModules = true;
              ProtectKernelTunables = true;
              LockPersonality = true;
              RestrictNamespaces = true;
              RestrictRealtime = true;
              RestrictAddressFamilies = [
                "AF_INET"
                "AF_INET6"
                "AF_NETLINK"
                "AF_UNIX"
              ];
              SystemCallArchitectures = "native";
            };
          };

        security.acme = lib.mkIf (acmeCerts != [ ]) {
          defaults.email = lib.mkIf (plan.acme_email or "" != "") (lib.mkDefault plan.acme_email);
          certs = lib.listToAttrs (
            map (c: {
              inherit (c) name;
              value = {
                domain = lib.head c.domains;
                extraDomainNames = lib.tail c.domains;
                group = certGroup c;
                reloadServices = certServices c;
              }
              // (
                if c.source == "dns" then
                  {
                    dnsProvider = c.dns;
                    environmentFile = "${renderedCert c.name}/dns.env";
                  }
                else
                  { webroot = acmeWebroot; }
              );
            }) acmeCerts
          );
        };

        services.nginx = lib.mkIf needsNginx {
          enable = true;
          # Each REALITY connection takes two; the default 512 fit a couple of users.
          eventsConfig = lib.mkIf (mux != null) (lib.mkDefault "worker_connections 16384;");
          streamConfig = lib.mkIf (mux != null) ''
            ${lib.optionalString (loopback != null) ''
              # The engine listens at both, and is reached as the client's family.
              map $remote_addr $princo_loopback {
                ~:      [::1];
                default 127.0.0.1;
              }
            ''}
            map $ssl_preread_server_name $princo_backend {
              ${lib.concatMapStringsSep "\n  " (r: "${r.sni} ${muxTarget r};") muxRoutes}
            }
            ${lib.optionalString (loopback != null) ''
              # The engine sees the client's address: nginx connects from it.
              map $ssl_preread_server_name $princo_bind {
                ${lib.concatMapStringsSep "\n  " (r: "${r.sni} ${muxBind r};") muxRoutes}
              }
            ''}
            server {
              # Drops vanished clients, which proxy_timeout would keep for an hour.
              listen ${toString mux.port} so_keepalive=3m:30s:4;
              listen [::]:${toString mux.port} so_keepalive=3m:30s:4;
              ssl_preread on;
              ${lib.optionalString (loopback != null) "proxy_bind $princo_bind transparent;"}
              proxy_pass $princo_backend;
              # Tunnels idle longer than nginx's 10 minutes.
              proxy_timeout 1h;
            }
          '';

          # The engine's domains: plain HTTP, only for ACME challenges.
          virtualHosts =
            lib.genAttrs engineHTTPDomains (_: {
              listen = lib.mkDefault http;
              locations."^~ /.well-known/acme-challenge/".root = acmeWebroot;
              locations."/".return = lib.mkDefault "404";
            })
            // lib.listToAttrs (
              map (d: {
                inherit (d) name;
                value =
                  let
                    cert = certNamed d.certificate;
                  in
                  {
                    onlySSL = true;
                    listen = [ ((parseAddr site.listen) // { ssl = true; }) ];
                    root = "${siteRoot}/${d.name}";
                  }
                  // (
                    if cert.source == "file" then
                      {
                        sslCertificate = "${renderedCert cert.name}/fullchain.pem";
                        sslCertificateKey = "${renderedCert cert.name}/key.pem";
                      }
                    else
                      { useACMEHost = cert.name; }
                  )
                  // siteServer d.name;
              }) siteDomains
            )
            // lib.optionalAttrs (site != null) {
              # Its plain HTTP side, which forceSSL would generate with logging on.
              "${lib.head siteNames}-http" = {
                serverName = lib.head siteNames;
                serverAliases = lib.tail siteNames;
                listen = http;
                locations."^~ /.well-known/acme-challenge/" = lib.mkIf (lib.any (c: c.source == "http") siteCerts) {
                  root = acmeWebroot;
                };
                locations."/".return = "301 https://$host$request_uri";
                extraConfig = ''
                  access_log off;
                  log_not_found off;
                '';
              };
            };
        };
        systemd.services.nginx = lib.mkMerge [
          # It serves certificates the engine does too.
          (lib.mkIf anyShared {
            serviceConfig.SupplementaryGroups = [ sharedGroup ];
          })
          # nginx reads the site that princo-render writes.
          (lib.mkIf (site != null) {
            wants = [ "princo-render.service" ];
            after = [ "princo-render.service" ];
          })
          # The soft limit of 1024 files would cap worker_connections.
          (lib.mkIf (mux != null) {
            serviceConfig.LimitNOFILE = lib.mkDefault 1048576;
          })
          # proxy_bind transparent binds to the clients' addresses.
          (lib.mkIf (loopback != null) {
            wants = [ "princo-loopback.service" ];
            after = [ "princo-loopback.service" ];
            serviceConfig = {
              AmbientCapabilities = [ "CAP_NET_RAW" ];
              CapabilityBoundingSet = [ "CAP_NET_RAW" ];
            };
          })
        ];
        # The node checks itself and reports what changed.
        systemd.services.princo-monitor = lib.mkIf (monitor != null) {
          description = "princo node ${cfg.node}: check the node and report what changed";
          wants = [ "network-online.target" ];
          after = [
            "network-online.target"
            "princo-render.service"
            "princo.service"
          ];
          # systemctl, to ask whether the engine runs.
          path = [ config.systemd.package ];
          serviceConfig = {
            Type = "oneshot";
            ExecStart = lib.escapeShellArgs [
              (lib.getExe cfg.package)
              "host"
              "monitor"
              "--config"
              "${outDir}/${monitor.config}"
              "--state"
              "/var/lib/princo/monitor-state.json"
            ];
            TimeoutStartSec = "90s";
            NoNewPrivileges = true;
            ProtectSystem = "strict";
            ReadWritePaths = [ "/var/lib/princo" ];
            ProtectHome = true;
            PrivateTmp = true;
            PrivateDevices = true;
            ProtectClock = true;
            ProtectControlGroups = true;
            ProtectHostname = true;
            ProtectKernelLogs = true;
            ProtectKernelModules = true;
            ProtectKernelTunables = true;
            LockPersonality = true;
            RestrictNamespaces = true;
            RestrictRealtime = true;
            RestrictAddressFamilies = [
              "AF_INET"
              "AF_INET6"
              "AF_NETLINK"
              "AF_UNIX"
            ];
            SystemCallArchitectures = "native";
          };
        };
        systemd.timers.princo-monitor = lib.mkIf (monitor != null) {
          description = "Check princo node ${cfg.node} every ${toString monitor.interval_seconds} seconds";
          wantedBy = [ "timers.target" ];
          timerConfig = {
            OnActiveSec = "30s";
            OnUnitActiveSec = "${toString monitor.interval_seconds}s";
            AccuracySec = "5s";
          };
        };
        systemd.services.princo-loopback = lib.mkIf (loopback != null) {
          description = "princo node ${cfg.node}: the engine's replies back to nginx";
          wantedBy = [ "multi-user.target" ];
          before = [ "nginx.service" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = [
              clearLoopback
              "${ip} route replace local 0.0.0.0/0 dev lo table ${table}"
              "${ip} -6 route replace local ::/0 dev lo table ${table}"
            ]
            ++ loopbackRules;
            ExecStop = [
              clearLoopback
            ];
          };
        };
      }

      {
        systemd.services = lib.listToAttrs (
          map (s: {
            name = "princo-${s.name}";
            value = {
              description = "princo reverse tunnel (${s.name})";
              wantedBy = [ "multi-user.target" ];
              requires = [ "princo-render.service" ];
              partOf = [ "princo-render.service" ];
              wants = [ "network-online.target" ];
              after = [
                "network-online.target"
                "princo-render.service"
              ];
              serviceConfig = {
                DynamicUser = true;
                LoadCredential = map (f: "${f}:${outDir}/${f}") s.files;
                ExecStart = "${pkgs.coreutils}/bin/env -C %d ${cfg.enginePkgs.frp}/bin/${s.binary} -c ${s.config}";
                Restart = "always";
                RestartSec = "10s";
                CapabilityBoundingSet = "";
                ProtectSystem = "strict";
                ProtectHome = true;
                PrivateDevices = true;
                RestrictAddressFamilies = [
                  "AF_INET"
                  "AF_INET6"
                  "AF_UNIX"
                ];
              };
            };
          }) (plan.frp or [ ])
        );
      }

      {
        systemd.services =
          # nginx answers the challenges of the HTTP-01 certificates; those
          # the site serves wait for it already.
          lib.genAttrs
            (map (c: "acme-order-renew-${c.name}") (lib.filter (c: !(serves "web" c)) (bySource "http")))
            (_: {
              wants = [ "nginx.service" ];
              after = [ "nginx.service" ];
            })
          # princo-render writes the DNS provider's credentials.
          // lib.genAttrs (map (c: "acme-order-renew-${c.name}") (bySource "dns")) (_: {
            wants = [ "princo-render.service" ];
            after = [ "princo-render.service" ];
          });
      }

      (lib.optionalAttrs (options ? sops) {
        sops.secrets = lib.mkIf useSops (
          lib.listToAttrs (
            map (s: {
              name = "princo/${s.file}";
              value = {
                # source.config indexes the config files.
                sopsFile = dirOf (lib.elemAt cfg.config s.source.config) + "/${s.source.file}";
                format = sopsFormat s.source.file;
                key = s.source.key;
                restartUnits = [ "princo-render.service" ];
              };
            }) (lib.filter (s: s.source.type == "sops") plan.secrets)
          )
        );
      })
    ]
  );
}

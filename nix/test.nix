# Runs node de of the fixture fleet, which has everything: all three
# protocols, the multiplexer with a passthrough site, and the subscription
# site. Certificates are ACME's self-signed stand-ins. Beside it, node fi
# runs xray with XHTTP behind Reality.
{ self }:
{ pkgs, ... }:

let
  fleet = [
    ../testdata/fleet/princo.yaml
    (pkgs.writeText "frp.yaml" ''
      princo: v1
      nodes:
        fi:
          address: fi
          exits:
            via-de: { via: de, users: all }
            via-us: { via: us, users: all }
          tunnels:
            de: { type: frp, listen_port: 7001, local_port: 17001 }
            us: { type: frp, listen_port: 7002, local_port: 17002 }
    '')
  ];
  # The fixture's plaintext secrets, one file per path, as a secrets dir.
  secretsDir =
    pkgs.runCommand "princo-test-secrets"
      {
        nativeBuildInputs = [
          pkgs.yq-go
          pkgs.jq
        ];
      }
      ''
        yq -o=json ${../testdata/fleet/secrets.test.yaml} > secrets.json
        jq -r 'paths(scalars) | join("/")' secrets.json | while read -r path; do
          mkdir -p "$out/$(dirname "$path")"
          jq -j --arg p "$path" 'getpath($p | split("/"))' secrets.json > "$out/$path"
        done
        mkdir -p "$out/nodes/fi/frp"
        echo synthetic-fi-de > "$out/nodes/fi/frp/de"
        echo synthetic-fi-us > "$out/nodes/fi/frp/us"
        echo 635f14d6-4f2a-48ec-bcac-766c394411ed > "$out/nodes/fi/chain"
      '';
  # Stand-ins for the preset's data, which is large.
  ruleData = {
    geoip = ../testdata/ruledata/geoip.dat;
    geosite = ../testdata/ruledata/geosite.dat;
  };
in
{
  name = "princo";

  nodes.machine =
    { pkgs, config, ... }:
    {
      imports = [ self.nixosModules.default ];
      services.princo = {
        enable = true;
        config = fleet;
        node = "de";
        secretsDir = "${secretsDir}";
        inherit ruleData;
      };
      security.acme.acceptTerms = true;
      # Keep the stand-ins: never ask a real CA.
      security.acme.defaults.server = "https://127.0.0.1:1/directory";
      environment.systemPackages = [
        pkgs.curl
        pkgs.netcat-openbsd
        pkgs.sing-box
        config.services.princo.package
      ];
    };

  nodes.fi =
    {
      pkgs,
      nodes,
      lib,
      ...
    }:
    {
      imports = [ self.nixosModules.default ];
      services.princo = {
        enable = true;
        config = fleet;
        node = "fi";
        frp.autoFirewall = true;
        frp.firewallRefreshSeconds = 1;
        secretsDir = "${secretsDir}";
        inherit ruleData;
      };
      # Simulate one stalled lookup without disturbing the host resolver.
      systemd.services.princo-frp-firewall.path = lib.mkBefore [
        (pkgs.writeShellScriptBin "getent" ''
          if [[ $3 == 203.0.113.7 && -e /run/slow-frp-dns ]]; then
            exec sleep 15
          fi
          exec ${pkgs.getent}/bin/getent "$@"
        '')
      ];
      # The updater must use the actual table name, not the NixOS option key.
      networking.nftables.tables."nixos-fw".name = "test-fw";
      networking.extraHosts = ''
        ${nodes.machine.networking.primaryIPAddress} de.example.com
        ${nodes.machine.networking.primaryIPv6Address} de.example.com
      '';
      security.acme.acceptTerms = true;
      environment.systemPackages = [
        pkgs.xray
        pkgs.openssl
      ];
    };

  testScript = ''
    fi.wait_for_unit("princo.service")
    fi.wait_for_open_port(443)
    fi.succeed("grep -q '@princo-xhttp' /proc/net/unix")  # the XHTTP fallback
    fi.succeed("XRAY_LOCATION_ASSET=/var/lib/princo/rules xray run -test -c /run/princo/files/xray.json")

    machine.wait_for_unit("princo-render.service")
    machine.wait_for_unit("princo.service")
    machine.wait_for_unit("nginx.service")
    fi.wait_for_unit("princo-frps-de.service")
    machine.wait_for_unit("princo-frpc-fi.service")
    # frps opens this socket only after frpc has authenticated and registered.
    fi.wait_until_succeeds("ss -Hltn 'sport = :17001' | grep -qF '127.0.0.1:17001'")
    machine.fail("nc -zw2 fi 17001")

    # Refresh the same way the timer does after an address change. Existing
    # connections can continue, but the old address cannot start a new one.
    fi.succeed("systemctl is-active princo-frp-firewall.timer")
    fi.succeed("systemctl cat princo-frp-firewall.timer | grep -F 'OnUnitInactiveSec=1s'")
    machine.fail("systemctl is-active princo-frp-firewall.timer")
    machine.succeed("nc -4 -zw2 fi 7001")
    fi.wait_for_unit("princo-frps-us.service")
    fi.succeed("nft -n list set inet test-fw princo_frp6 | grep -F ' . 7001'")
    machine.fail("nc -4 -zw2 fi 7002")  # another upstream's port

    # A stalled US lookup must not let DE's five-second grant expire.
    fi.succeed("touch /run/slow-frp-dns; systemctl restart princo-frp-firewall.service --no-block")
    fi.succeed("sleep 6")
    machine.succeed("nc -4 -zw2 fi 7001")
    fi.fail("nft -n list set inet test-fw princo_frp4 | grep -F ' . 7002'")
    # Keep manual refreshes below from racing an in-flight timer activation.
    fi.succeed("systemctl stop princo-frp-firewall.timer princo-frp-firewall.service")
    fi.succeed("rm /run/slow-frp-dns")

    fi.succeed("cp /etc/hosts /tmp/original-hosts; rm /etc/hosts; grep -v de.example.com /tmp/original-hosts > /etc/hosts")
    fi.succeed("systemctl start princo-frp-firewall.service")
    fi.fail("nft -n list set inet test-fw princo_frp4 | grep -F ' . 7001'")
    fi.succeed("nft -n list set inet test-fw princo_frp4 | grep -F '203.0.113.7 . 7002'")
    fi.succeed("echo '192.0.2.7 de.example.com' >> /etc/hosts; systemctl start princo-frp-firewall.service")
    fi.succeed("nft -n list set inet test-fw princo_frp4 | grep -F '192.0.2.7 . 7001'")
    machine.fail("nc -4 -zw2 fi 7001")
    fi.succeed("cp /tmp/original-hosts /etc/hosts; systemctl start princo-frp-firewall.service princo-frp-firewall.timer")
    machine.succeed("nc -4 -zw2 fi 7001")

    machine.succeed("sing-box check -c /run/princo/files/sing-box.json")
    machine.wait_for_open_port(443)   # nginx stream
    machine.wait_for_open_port(8444)  # vless-reality behind it
    machine.wait_for_open_port(8445)  # naive behind it
    machine.succeed("ss -Hlun 'sport = :443' | grep -q .")  # hysteria2
    conf = machine.succeed("systemctl cat nginx.service | grep -o '/nix/store/[^ ]*nginx.conf' | head -1").strip()
    machine.succeed(f"grep -q 'worker_connections 16384;' {conf}")
    machine.succeed(f"grep -Fq 'listen 443 so_keepalive=3m:30s:4;' {conf}")
    machine.succeed(f"grep -Fq 'listen [::]:443 so_keepalive=3m:30s:4;' {conf}")
    machine.succeed("grep -Eq '^Max open files +1048576' /proc/$(systemctl show -P MainPID nginx.service)/limits")

    # Through the multiplexer to the subscription site.
    token = machine.succeed("awk '$1 == \"alice\" {print $2}' /run/princo/files/tokens.txt").strip()
    curl = "curl -sfk --resolve subs.example.com:443:127.0.0.1 https://subs.example.com/" + token
    links = machine.succeed(curl + "/ | base64 -d")
    headers = machine.succeed(curl + "/ -D - -o /dev/null")
    assert "profile-web-page-url: https://subs.example.com/" + token + "/qr" in headers, headers
    assert "#de-reality" in links, links
    profile = machine.succeed(curl + "/ -A 'SFA (sing-box 1.14)'")
    assert '"outbounds"' in profile, profile
    assert machine.succeed(curl + "/sing-box") == profile
    assert '"auto_redirect": true' in machine.succeed(curl + "/sing-box/linux")
    assert '"auto_redirect"' not in profile, profile
    machine.fail(curl + "/sing-box/macos")
    assert machine.succeed(curl + "/base64 -A 'SFA (sing-box 1.14)' | base64 -d") == links
    # The profile's rule sets come from the site: the node's own.
    assert "https://subs.example.com/rules/geoip-ru.srs" in profile, profile
    rules = "curl -sfk --resolve subs.example.com:443:127.0.0.1 https://subs.example.com/rules/"
    machine.succeed(rules + "geoip-ru.srs -o /tmp/geoip-ru.srs")
    machine.succeed("cmp /tmp/geoip-ru.srs /var/lib/princo/rules/geoip-ru.srs")
    assert "match" in machine.succeed("sing-box rule-set match -f binary /tmp/geoip-ru.srs 5.3.1.1 2>&1")
    assert "etag" not in machine.succeed(rules + "geoip-ru.srs -D - -o /dev/null").lower()
    machine.fail(rules + "missing.srs")
    assert "qr-sub.svg" in machine.succeed(curl + "/qr")
    assert "<svg" in machine.succeed(curl + "/qr-sub.svg")
    machine.fail("curl -sfk --resolve subs.example.com:443:127.0.0.1 https://subs.example.com/tokens.txt")
    # Its other domain serves the same users under its own name.
    other = "curl -sfk --resolve subs.example.org:443:127.0.0.1 https://subs.example.org/" + token
    assert machine.succeed(other + "/ | base64 -d") == links
    headers = machine.succeed(other + "/ -D - -o /dev/null")
    assert "profile-web-page-url: https://subs.example.org/" + token + "/qr" in headers, headers
    profile = machine.succeed(other + "/sing-box")
    assert "https://subs.example.org/rules/geoip-ru.srs" in profile, profile
    assert "subs.example.com" not in profile + machine.succeed(other + "/qr"), profile
    machine.fail(curl + "/missing.svg")
    # Subscription URLs grant access.
    assert token not in machine.succeed("cat /var/log/nginx/*.log && journalctl -u nginx --no-pager")

    # Behind the multiplexer, the engine sees who connects, over either family.
    machine.wait_for_unit("princo-loopback.service")
    machine.fail("ss -Hltn 'sport = :8445' | grep -v '%lo:'")  # only on loopback
    machine.succeed("ss -Hltn 'sport = :8446' | grep -qF '127.0.0.1:8446'")  # the stats API, on loopback
    for family in ["4", "6"]:
        addr = machine.succeed(f"ip -{family} -o addr show dev eth1 scope global | awk '{{print $4}}' | cut -d/ -f1").strip()
        peer = fi.succeed(f"ip -{family} -o addr show dev eth1 scope global | awk '{{print $4}}' | cut -d/ -f1").strip()
        host = f"[{addr}]" if family == "6" else addr
        fi.succeed(f"(sleep 60 | openssl s_client -connect {host}:443 -servername naive-de.example.com -quiet >/dev/null 2>&1 &)")
        machine.wait_until_succeeds(f"ss -Htn state established 'sport = :8445' | grep -qF '{peer}'", timeout=30)
    # The site, which isn't the engine, still sees nginx.
    machine.succeed(curl + "/ -o /dev/null")

    # The node checks itself on a timer. Offline, WARP fails its check; the
    # engine and the certificates pass theirs.
    machine.succeed("systemctl is-active princo-monitor.timer")
    assert "OnUnitActiveSec=300s" in machine.succeed("systemctl cat princo-monitor.timer")
    checks = machine.succeed("princo host monitor --dry-run --config /run/princo/files/monitor.json")
    assert "ok   engine" in checks, checks
    assert "ok   certificate/de.example.com" in checks, checks
    # Naive and nginx present the certificates on disk.
    assert "ok   served/naive-de.example.com: princo.service presents" in checks, checks
    assert "ok   served/subs.example.com: nginx.service presents" in checks, checks
    assert "FAIL warp" in checks, checks
    machine.succeed("stat -c %a /run/princo/files/monitor.json | grep -qx 640")

    # The engine reads its files through its group, not by bypassing permissions.
    caps = machine.succeed("grep CapEff /proc/$(systemctl show -P MainPID princo.service)/status")
    assert int(caps.split()[1], 16) & (1 << 2) == 0, caps  # CAP_DAC_READ_SEARCH

    closure = machine.succeed("nix-store -qR /run/current-system | grep -v princo-test-secrets").split()
    assert len(closure) > 100, closure
    machine.fail("grep -rlF wGTHAZhzR " + " ".join(closure))
  '';
}

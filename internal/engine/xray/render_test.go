package xray

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dfjay/princo/internal/config"
	"github.com/dfjay/princo/internal/fleet"
	"github.com/dfjay/princo/internal/fleet/fleettest"
	"github.com/dfjay/princo/internal/secrets"
)

var update = flag.Bool("update", false, "rewrite golden files")

const fixture = "../../../testdata/fleet"

// TestGolden renders every xray node of the fixture fleet and compares
// against testdata/fleet/golden; run with -update to accept changes.
func TestGolden(t *testing.T) {
	f := fleettest.Load(t, fixture)
	e := New()
	for _, n := range xrayNodes(f) {
		t.Run("server-"+n.Name, func(t *testing.T) {
			got, err := e.RenderServer(f, n.Name)
			require.NoError(t, err)
			path := filepath.Join(fixture, "golden", "server-"+n.Name+".json")
			if *update {
				require.NoError(t, os.WriteFile(path, append(got, '\n'), 0o644))
				return
			}
			want, err := os.ReadFile(path)
			require.NoError(t, err, "missing golden file; run go test -update")
			require.JSONEq(t, string(want), string(got))
		})
	}
}

func TestFRP(t *testing.T) {
	f := fleettest.WithFRP(t, fixture, fleet.Xray)
	data, err := New().RenderServer(f, "relay")
	require.NoError(t, err)
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(data, &cfg))
	sniff := cfg["inbounds"].([]any)[0].(map[string]any)["sniffing"].(map[string]any)
	require.Equal(t, []any{fleet.RelayIP}, sniff["ipsExcluded"])
	require.Contains(t, cfg["routing"].(map[string]any)["rules"], map[string]any{
		"user": []any{"bob"}, "network": "tcp", "ip": []any{fleet.RelayIP},
		"port": "17002", "outboundTag": "relay:us",
	})
	obs := cfg["outbounds"].([]any)
	hop := obs[0].(map[string]any)["settings"].(map[string]any)
	require.Equal(t, "127.0.0.1", hop["address"])
	require.Equal(t, 17001.0, hop["port"])
	us, _ := f.Node("us")
	var relay map[string]any
	for _, ob := range obs {
		o := ob.(map[string]any)
		if o["tag"] == "relay:us" {
			relay = o
		}
	}
	require.Equal(t, "vless", relay["protocol"])
	require.Equal(t, us.IncomingTunnels[0].RelayAccount().UUID, relay["settings"].(map[string]any)["id"])
	require.Equal(t, "reality", relay["streamSettings"].(map[string]any)["security"])
	xrayCheck(t, data)
	us.Engine = fleet.Xray
	data, err = New().RenderServer(f, "us")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &cfg))
	require.Contains(t, cfg["routing"].(map[string]any)["rules"], map[string]any{"user": []any{"relay:relay"}, "outboundTag": "block"})
	require.Contains(t, cfg["outbounds"], map[string]any{
		"protocol": "freedom", "tag": "relay:in:listener",
		"settings": map[string]any{
			"redirect": "127.0.0.1:443",
			"finalRules": []any{map[string]any{
				"action": "allow", "network": "tcp", "ip": []any{"127.0.0.1/32"}, "port": "443",
			}},
		},
	})
	xrayCheck(t, data)
}

func TestExits(t *testing.T) {
	f := fleettest.WithExits(t, fixture)
	data, err := New().RenderServer(f, "fi")
	require.NoError(t, err)
	xrayCheck(t, data)
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(data, &cfg))
	out := cfg["outbounds"].([]any)
	require.Equal(t, "warp", out[0].(map[string]any)["tag"])
	require.Equal(t, map[string]any{
		"tag": "proxy:home", "protocol": "socks",
		"settings": map[string]any{"address": "home.example.net", "port": float64(1080), "user": "test-login", "pass": "test-pass"},
	}, out[1])
	require.Equal(t, "tls", out[2].(map[string]any)["streamSettings"].(map[string]any)["security"])
	require.Equal(t, "http", out[3].(map[string]any)["protocol"])
	require.Len(t, out, 7, "named and primary WARP share one outbound")
	hop := out[5].(map[string]any)
	require.Equal(t, "de/reality:warp", hop["tag"])
	chainID := func(from, exit string) string {
		t.Helper()
		node, _ := f.Node(from)
		for _, x := range node.Exits {
			if x.Name == exit {
				require.NotEmpty(t, x.Egress.Chain.UUID)
				return x.Egress.Chain.UUID
			}
		}
		t.Fatalf("no exit %s:%s", from, exit)
		return ""
	}
	require.Equal(t, chainID("fi", "via-de"), hop["settings"].(map[string]any)["id"])
	routing := cfg["routing"].(map[string]any)
	require.Equal(t, "IPOnDemand", routing["domainStrategy"], "the named proxy guard is the only IP rule")
	rules := routing["rules"].([]any)
	home := []any{"alice.home", "chain:relay:home"}
	require.Contains(t, rules, map[string]any{"user": home, "network": "udp", "outboundTag": "block"})
	require.Contains(t, rules, map[string]any{"user": home, "outboundTag": "proxy:home"})
	require.Contains(t, rules, map[string]any{"user": []any{"alice.via-de"}, "outboundTag": "de/reality:warp"})
	require.Contains(t, rules, map[string]any{"user": []any{"alice"}, "port": "80", "outboundTag": "direct"})
	n, _ := f.Node("fi")
	u, _ := f.User("alice")
	for _, in := range cfg["inbounds"].([]any) {
		settings := in.(map[string]any)["settings"].(map[string]any)
		hop := map[string]any{"id": chainID("relay", "fi-home"), "flow": vision, "email": "chain:relay:home"}
		if in.(map[string]any)["tag"] == "vless-reality-in" {
			require.Contains(t, settings["clients"], hop)
		} else {
			require.NotContains(t, fmt.Sprint(settings["clients"]), hop["id"])
		}
		require.Equal(t, "alice.home", settings["clients"].([]any)[1].(map[string]any)["email"])
		require.Equal(t, u.Accounts(n)[1].UUID, settings["clients"].([]any)[1].(map[string]any)["id"])
	}
}

func TestPrimaryProxyWithoutUserRules(t *testing.T) {
	f := edgeFleet(t)
	n, _ := f.Node("a")
	n.Egress = fleet.Egress{Kind: fleet.EgressProxy, Proxy: &fleet.Proxy{Name: "home", Type: fleet.ProxyHTTP, Host: "gateway.example.com", Port: 3128}}
	data, err := New().RenderServer(f, n.Name)
	require.NoError(t, err)
	xrayCheck(t, data)
	var cfg struct {
		Routing struct {
			DomainStrategy string
			Rules          []struct {
				IP          []string
				OutboundTag string
			}
		}
	}
	require.NoError(t, json.Unmarshal(data, &cfg))
	require.Equal(t, "IPOnDemand", cfg.Routing.DomainStrategy)
	guard := cfg.Routing.Rules[1] // after the node's DNS
	require.Equal(t, "block", guard.OutboundTag)
	require.Contains(t, guard.IP, "127.0.0.0/8")
}

func TestRuleSets(t *testing.T) {
	f := fleettest.Load(t, fixture)
	cfg, err := New().RenderServer(f, "fi")
	require.NoError(t, err)
	require.Equal(t, []string{"geoip.dat", "geosite.dat"}, New().RuleSets(cfg))
	require.Empty(t, New().RuleSets([]byte(`{"routing": {}}`)))
}

// TestXrayCheck runs `xray run -test` on every rendered node, with the
// geodata of xray's package.
func TestXrayCheck(t *testing.T) {
	bin, err := exec.LookPath("xray")
	if err != nil {
		if os.Getenv("PRINCO_ENGINES") != "" {
			t.Fatal("xray not in PATH")
		}
		t.Skip("xray not in PATH")
	}
	f := fleettest.Load(t, fixture)
	for _, n := range xrayNodes(f) {
		t.Run("server-"+n.Name, func(t *testing.T) {
			data, err := New().RenderServer(f, n.Name)
			require.NoError(t, err)
			require.True(t, json.Valid(data))
			path := filepath.Join(t.TempDir(), "config.json")
			require.NoError(t, os.WriteFile(path, data, 0o600))
			out, err := exec.CommandContext(t.Context(), bin, "run", "-test", "-c", path).CombinedOutput()
			require.NoError(t, err, string(out))
		})
	}
}

// edgeFleet has what the fixture lacks: a UDP DNS server on its own port
// behind a DNS rule, and a user named like the chain hop into the node.
func edgeFleet(t *testing.T) *fleet.Fleet {
	t.Helper()
	cfg, err := config.Parse([]byte(`
princo: v1
nodes:
  a:
    address: a.example.com
    engine: xray
    protocols:
      reality: { server_name: s.example.com, short_id: "01", public_key: x1UdIXGj0boXzk96E0ZBwNxdTvF-YwsK4XGVqVhvfFc }
    exits: { default: warp }
    dns:
      servers:
        corp: { address: "udp://10.0.0.1:5353" }
        quad9: { address: https://dns.quad9.net }
      final: quad9
      strategy: prefer_ipv6
      rules:
        - { match: [domain_suffix:corp.example], server: corp }
  relay:
    address: relay.example.com
    protocols:
      reality: { server_name: s.example.com, short_id: "02", public_key: p }
    exits: { default: a }
users:
  chain-relay: { nodes: [a] }
`))
	require.NoError(t, err)
	f, err := fleet.Build(cfg, secrets.NewStore(map[string]any{
		"users": map[string]any{"chain-relay": "dbc5aca6-f0dd-416d-b30f-813754d72f99"},
		"nodes": map[string]any{
			"a": map[string]any{
				"reality": "WJcIvGK46S17DFQ3-QnhPr0P6hJ1QYZWZiFp7jUgzXk",
				"warp": map[string]any{
					"private_key": "aCzPQ1cG5D0b4rBW1ZJvXyeyqbPBJwe4ttkRwEeIvGs=",
					"ipv4":        "172.16.0.3/32",
					"ipv6":        "2606:4700:110:8000::3/128",
				},
			},
			"relay": map[string]any{"reality": "k", "chain": "755f7363-f3ff-4523-b419-f2e71e80e7fd"},
		},
	}))
	require.NoError(t, err)
	return f
}

func TestRenderServer_Edges(t *testing.T) {
	data, err := New().RenderServer(edgeFleet(t), "a")
	require.NoError(t, err)
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(data, &cfg))

	dns := cfg["dns"].(map[string]any)
	require.Equal(t, []any{
		map[string]any{
			"address": "10.0.0.1", "port": 5353.0,
			"domains": []any{"domain:corp.example"}, "skipFallback": true, "finalQuery": true,
		},
		map[string]any{"address": "https+local://dns.quad9.net/dns-query"},
	}, dns["servers"])
	routing := cfg["routing"].(map[string]any)
	rules := routing["rules"].([]any)
	require.Equal(t, map[string]any{"inboundTag": []any{dns["tag"]}, "outboundTag": "direct"}, rules[0],
		"the resolver's own queries skip the egress")
	require.NotContains(t, routing, "domainStrategy", "no IP rules to resolve for")

	warp := cfg["outbounds"].([]any)[0].(map[string]any)
	require.Equal(t, "ForceIPv6v4", warp["targetStrategy"])

	var emails []any
	for _, c := range cfg["inbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)["clients"].([]any) {
		emails = append(emails, c.(map[string]any)["email"])
	}
	require.Equal(t, []any{"chain-relay", "chain:relay"}, emails)

	if bin, err := exec.LookPath("xray"); err == nil {
		path := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(path, data, 0o600))
		out, err := exec.CommandContext(t.Context(), bin, "run", "-test", "-c", path).CombinedOutput()
		require.NoError(t, err, string(out))
	}
}

// The first transport takes the port and Reality; XHTTP beside tcp is the
// fixture's fi. Alone, gRPC or XHTTP is the Reality inbound itself, with
// no Vision flow and no fallback.
func TestRenderServer_Transports(t *testing.T) {
	for kind, tc := range map[string]struct {
		transport fleet.Transport
		stream    map[string]any
	}{
		"grpc": {
			fleet.Transport{Kind: fleet.TransportGRPC, ServiceName: "svc"},
			map[string]any{"network": "grpc", "grpcSettings": map[string]any{"serviceName": "svc"}},
		},
		"xhttp": {
			fleet.Transport{Kind: fleet.TransportXHTTP, Path: "/p", Mode: "auto"},
			map[string]any{"network": "xhttp", "xhttpSettings": map[string]any{"path": "/p"}},
		},
	} {
		t.Run(kind, func(t *testing.T) {
			f := fleettest.Load(t, fixture)
			fi, _ := f.Node("fi")
			fi.Reality.Transports = []fleet.Transport{tc.transport}
			data, err := New().RenderServer(f, "fi")
			require.NoError(t, err)
			var cfg map[string]any
			require.NoError(t, json.Unmarshal(data, &cfg))

			inbounds := cfg["inbounds"].([]any)
			require.Len(t, inbounds, 1)
			in := inbounds[0].(map[string]any)
			require.Equal(t, "vless-reality-in", in["tag"])
			require.Equal(t, 443.0, in["port"])
			settings := in["settings"].(map[string]any)
			require.NotContains(t, settings, "fallbacks")
			// relay runs sing-box, which comes by gRPC but has no XHTTP.
			const reporter = "0c1d6a52-8e0b-4f6e-9d1c-3b7a5e2f4a61"
			if kind == "grpc" {
				require.Contains(t, settings["clients"], map[string]any{"id": reporter, "email": "monitor:relay"})
			} else {
				for _, c := range settings["clients"].([]any) {
					require.NotEqual(t, reporter, c.(map[string]any)["id"])
				}
			}
			stream := in["streamSettings"].(map[string]any)
			require.Equal(t, "reality", stream["security"])
			require.Contains(t, stream, "realitySettings")
			for k, v := range tc.stream {
				require.Equal(t, v, stream[k], k)
			}
			xrayCheck(t, data)
		})
	}
}

// Every transport fleet lists for xray has its renderer, and a node the
// renderer can't serve or reach is an error.
func TestTransportsRendered(t *testing.T) {
	for _, kind := range fleet.EngineTransports(engineName) {
		require.Contains(t, transports, kind)
	}
	for want, ts := range map[string][]fleet.Transport{
		"node fi: no reality transport xray speaks":            nil,
		"node fi: xray renders no reality transport \"quic\"":  {{Kind: "quic"}},
		"node fi: xray doesn't serve its 3 reality transports": {{Kind: fleet.TransportTCP}, {Kind: fleet.TransportXHTTP}, {Kind: fleet.TransportGRPC}},
		// XHTTP would sit behind gRPC, which has no fallback to it.
		"node fi: xray doesn't serve its 2 reality transports": {{Kind: fleet.TransportGRPC, ServiceName: "s"}, {Kind: fleet.TransportXHTTP, Path: "/p"}},
	} {
		f := fleettest.Load(t, fixture)
		fi, _ := f.Node("fi")
		fi.Reality.Transports = ts
		_, err := New().RenderServer(f, "fi")
		require.ErrorContains(t, err, want)
	}
	f := fleettest.Load(t, fixture)
	fi, _ := f.Node("fi")
	fi.Egress = fleet.Egress{Kind: fleet.EgressNode, Node: &fleet.Node{Name: "up", Reality: &fleet.Reality{}}}
	_, err := New().RenderServer(f, "fi")
	require.ErrorContains(t, err, "node up: no reality transport xray speaks")
}

// From princo.yaml to both ends of a hop: an xray node chains to one of
// XHTTP alone, which takes the hop's account by that transport.
func TestChainOverXHTTP(t *testing.T) {
	cfg, err := config.Parse([]byte(`
princo: v1
defaults:
  engine: xray
  protocols:
    reality: { server_name: s.example.com }
nodes:
  exit:
    address: exit.example.com
    protocols:
      reality: { short_id: "01", public_key: x1UdIXGj0boXzk96E0ZBwNxdTvF-YwsK4XGVqVhvfFc, transports: { xhttp: { path: /p, mode: stream-up } } }
  entry:
    address: entry.example.com
    protocols:
      reality: { short_id: "02", public_key: x1UdIXGj0boXzk96E0ZBwNxdTvF-YwsK4XGVqVhvfFc, transports: { tcp: {}, xhttp: { path: /q } } }
    exits: { default: exit }
users:
  u: { nodes: [entry] }
client:
  groups:
    proxy: {}
`))
	require.NoError(t, err)
	f, err := fleet.Build(cfg, secrets.NewStore(map[string]any{
		"users": map[string]any{"u": "dbc5aca6-f0dd-416d-b30f-813754d72f99"},
		"nodes": map[string]any{
			"exit":  map[string]any{"reality": "WJcIvGK46S17DFQ3-QnhPr0P6hJ1QYZWZiFp7jUgzXk"},
			"entry": map[string]any{"reality": "WJcIvGK46S17DFQ3-QnhPr0P6hJ1QYZWZiFp7jUgzXk", "chain": "755f7363-f3ff-4523-b419-f2e71e80e7fd"},
		},
	}))
	require.NoError(t, err)
	render := func(name string) map[string]any {
		data, err := New().RenderServer(f, name)
		require.NoError(t, err)
		xrayCheck(t, data)
		var cfg map[string]any
		require.NoError(t, json.Unmarshal(data, &cfg))
		return cfg
	}

	hop := render("entry")["outbounds"].([]any)[0].(map[string]any)
	require.Equal(t, "exit/reality-xhttp", hop["tag"])
	require.Equal(t, map[string]any{"path": "/p", "mode": "stream-up"}, hop["streamSettings"].(map[string]any)["xhttpSettings"])

	in := render("exit")["inbounds"].([]any)[0].(map[string]any)
	require.Equal(t, "xhttp", in["streamSettings"].(map[string]any)["network"])
	require.Equal(t, []any{map[string]any{"id": "755f7363-f3ff-4523-b419-f2e71e80e7fd", "email": "chain:entry"}},
		in["settings"].(map[string]any)["clients"], "exit has no users of its own")
}

// An xray node reaches its upstream by the upstream's transport, XHTTP
// included, which only xray connects by.
func TestRenderServer_DialsTransports(t *testing.T) {
	for kind, tc := range map[string]struct {
		transport fleet.Transport
		stream    map[string]any
	}{
		"grpc": {
			fleet.Transport{Kind: fleet.TransportGRPC, ServiceName: "svc"},
			map[string]any{"network": "grpc", "grpcSettings": map[string]any{"serviceName": "svc"}},
		},
		"xhttp": {
			fleet.Transport{Kind: fleet.TransportXHTTP, Path: "/p", Mode: "stream-one"},
			map[string]any{"network": "xhttp", "xhttpSettings": map[string]any{"path": "/p", "mode": "stream-one"}},
		},
	} {
		t.Run(kind, func(t *testing.T) {
			f := fleettest.Load(t, fixture)
			fi, _ := f.Node("fi")
			up := &fleet.Node{Name: "up", Engine: "xray", Address: "up.example.com", Reality: &fleet.Reality{
				ServerName: "s.example.com", ShortID: "01", PublicKey: "x1UdIXGj0boXzk96E0ZBwNxdTvF-YwsK4XGVqVhvfFc",
				Transports: []fleet.Transport{tc.transport},
			}}
			fi.Egress = fleet.Egress{Kind: fleet.EgressNode, Node: up, Chain: fleet.Account{UUID: "755f7363-f3ff-4523-b419-f2e71e80e7fd"}}
			data, err := New().RenderServer(f, "fi")
			require.NoError(t, err)
			var cfg map[string]any
			require.NoError(t, json.Unmarshal(data, &cfg))

			hop := cfg["outbounds"].([]any)[0].(map[string]any)
			require.Equal(t, "up/reality-"+kind, hop["tag"])
			require.NotContains(t, hop["settings"], "flow")
			stream := hop["streamSettings"].(map[string]any)
			require.Equal(t, "reality", stream["security"])
			for k, v := range tc.stream {
				require.Equal(t, v, stream[k], k)
			}
			xrayCheck(t, data)
		})
	}
}

// fi takes relay's reports in the fixture; here it also sends its own
// through de and us.
func TestRenderServer_MonitorVia(t *testing.T) {
	f := fleettest.Load(t, fixture)
	fi, _ := f.Node("fi")
	de, _ := f.Node("de")
	us, _ := f.Node("us")
	fi.MonitorVia, fi.MonitorUUID = []*fleet.Node{de, us}, "11111111-2222-4333-8444-555555555555"
	data, err := New().RenderServer(f, "fi")
	require.NoError(t, err)
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(data, &cfg))

	inbounds := cfg["inbounds"].([]any)
	require.Equal(t, map[string]any{
		"tag": "monitor-in", "listen": "127.0.0.1", "port": 8447.0, "protocol": "socks",
		"settings": map[string]any{"auth": "password", "udp": false, "accounts": []any{
			map[string]any{"user": "de", "pass": "11111111-2222-4333-8444-555555555555"},
			map[string]any{"user": "us", "pass": "11111111-2222-4333-8444-555555555555"},
		}},
	}, inbounds[len(inbounds)-1])
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	require.Equal(t, []any{
		map[string]any{"inboundTag": []any{"monitor-in"}, "user": []any{"de"}, "outboundTag": "monitor:de"},
		map[string]any{"inboundTag": []any{"monitor-in"}, "user": []any{"us"}, "outboundTag": "monitor:us"},
		map[string]any{"inboundTag": []any{"monitor-in"}, "outboundTag": "block"},
	}, rules[:3])
	outbounds := cfg["outbounds"].([]any)
	require.Equal(t, "warp", outbounds[0].(map[string]any)["tag"], "what no rule matches still leaves by the egress")
	hop := outbounds[len(outbounds)-1].(map[string]any)
	require.Equal(t, "monitor:us", hop["tag"])
	require.Equal(t, "11111111-2222-4333-8444-555555555555", hop["settings"].(map[string]any)["id"])
	xrayCheck(t, data)

	// And takes relay's, past its WARP.
	f = fleettest.Load(t, fixture)
	data, err = New().RenderServer(f, "fi")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &cfg))
	require.Equal(t, map[string]any{"user": []any{"monitor:relay"}, "outboundTag": "direct"}, cfg["routing"].(map[string]any)["rules"].([]any)[0])
	xrayCheck(t, data)
}

// xrayCheck has xray, when there is one, load config.
func xrayCheck(t *testing.T, config []byte) {
	t.Helper()
	if bin, err := exec.LookPath("xray"); err == nil {
		path := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(path, config, 0o600))
		out, err := exec.CommandContext(t.Context(), bin, "run", "-test", "-c", path).CombinedOutput()
		require.NoError(t, err, string(out))
	}
}

func xrayNodes(f *fleet.Fleet) []*fleet.Node {
	var out []*fleet.Node
	for _, n := range f.Nodes {
		if n.Engine == "xray" {
			out = append(out, n)
		}
	}
	return out
}

// ip:private needs no geoip data: its ranges are in the config.
func TestCompileMatch_Private(t *testing.T) {
	rules := compileMatch([]fleet.Matcher{{Kind: fleet.MatchIP, Value: "private"}}, "block")
	require.Len(t, rules, 1)
	ips := rules[0]["ip"].([]string)
	require.Contains(t, ips, "10.0.0.0/8")
	require.Contains(t, ips, "fc00::/7")
	require.Empty(t, New().RuleSets([]byte(`{"ip": ["10.0.0.0/8"]}`)))
}

func TestRenderLog(t *testing.T) {
	require.Equal(t, map[string]any{"loglevel": "warning"}, renderLog(fleet.LogWarn))
	require.Equal(t, map[string]any{"loglevel": "debug"}, renderLog("debug"))
	require.Equal(t, map[string]any{"loglevel": "none", "access": "none"}, renderLog(fleet.LogNone))
}

func TestRealityTarget(t *testing.T) {
	f := fleettest.Load(t, fixture)
	fi, _ := f.Node("fi")
	fi.Reality.TargetHost, fi.Reality.TargetPort = "127.0.0.1", 8443
	data, err := New().RenderServer(f, "fi")
	require.NoError(t, err)
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(data, &cfg))
	for _, in := range cfg["inbounds"].([]any) {
		if in := in.(map[string]any); in["tag"] == "vless-reality-in" {
			reality := in["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
			require.Equal(t, "127.0.0.1:8443", reality["target"])
			require.Equal(t, []any{fi.Reality.ServerName}, reality["serverNames"])
			return
		}
	}
	t.Fatal("no reality inbound")
}

// Behind the multiplexer, Reality listens on loopback alone, for both
// families: the multiplexer connects as the client's.
func TestRenderServer_BehindMux(t *testing.T) {
	f := fleettest.Load(t, fixture)
	fi, _ := f.Node("fi")
	fi.Passthrough = []fleet.Passthrough{{Host: "example.com", Target: "127.0.0.1:8443"}}
	data, err := New().RenderServer(f, "fi")
	require.NoError(t, err)
	var cfg map[string]any
	require.NoError(t, json.Unmarshal(data, &cfg))
	in := cfg["inbounds"].([]any)[0].(map[string]any)
	require.Equal(t, "vless-reality-in", in["tag"])
	require.Equal(t, "::", in["listen"])
	require.EqualValues(t, fleet.MuxRealityPort, in["port"])
	require.Equal(t, map[string]any{"customSockopt": []any{map[string]any{
		"system": "linux", "network": "tcp", "level": "1", "opt": "25", "type": "str", "value": "lo",
	}}}, in["streamSettings"].(map[string]any)["sockopt"])

	if bin, err := exec.LookPath("xray"); err == nil && runtime.GOOS == "linux" {
		path := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(path, data, 0o600))
		cmd := exec.CommandContext(t.Context(), bin, "run", "-test", "-c", path)
		cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Join("..", "..", "..", "testdata", "ruledata"))
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
}

package fleet

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dfjay/princo/internal/config"
	"github.com/dfjay/princo/internal/secrets"
)

const groupedFleet = `princo: v1
defaults:
  protocols:
    reality: { server_name: www.example.org, short_id: abcd }
  exits: { default: b }
nodes:
  a:
    address: a.example.org
    protocols: { reality: { public_key: a } }
    tags: [domestic]
    tunnels:
      b: { type: frp, listen_port: 7001 }
    exits:
      extra: { via: direct, users: [both] }
  b:
    address: b.example.org
    protocols: { reality: { public_key: b } }
    exits: { default: direct }
  c:
    address: c.example.org
    protocols: { reality: { public_key: c } }
    exits: { default: direct }
users:
  both: {}
  entry: { nodes: [a] }
  exit: { nodes: [b] }
`

func grouped(t *testing.T, src string) (*Fleet, error) {
	t.Helper()
	c, err := config.Parse([]byte(src))
	if err != nil {
		return nil, err
	}
	return Build(c, secrets.AllPlaceholders{})
}

func TestTunnelIndependentOfGroups(t *testing.T) {
	before, err := grouped(t, groupedFleet)
	require.NoError(t, err)
	a, _ := before.Node("a")
	b, _ := before.Node("b")
	require.Same(t, b, a.Egress.Node)
	require.Equal(t, EgressDirect, b.Egress.Kind)
	require.Equal(t, "www.example.org", a.Reality.ServerName)
	require.Equal(t, []string{"both"}, a.TunnelTo(b).RelayUsers)
	port := a.TunnelTo(b).LocalPort
	require.GreaterOrEqual(t, port, 10000)
	require.Less(t, port, 30000)

	after, err := grouped(t, strings.Replace(groupedFleet, "    tunnels:", "    tunnels:\n      c: { type: frp, listen_port: 7002 }", 1)+`
client:
  groups:
    proxy: { nodes: [b], relay: [a], fallback: direct }
    domestic: { nodes: tag:domestic, fallback: direct }
    other: { nodes: "!tag:domestic", fallback: direct }
monitor:
  notify:
    ops: { type: webhook, via: [b,c] }
  reach:
    - { from: [a], to: [c] }
`)
	require.NoError(t, err)
	a, _ = after.Node("a")
	b, _ = after.Node("b")
	c, _ := after.Node("c")
	require.Equal(t, []string{"both"}, a.TunnelTo(b).RelayUsers)
	require.Equal(t, port, a.TunnelTo(b).LocalPort)
	require.Equal(t, []*Node{c}, after.Reaches(a))
	require.Equal(t, []*Node{b, c}, a.MonitorVia)
	g := after.Client.Groups
	require.True(t, g[0].Members.Matches(b))
	require.False(t, g[0].Members.Matches(c))
	require.True(t, g[0].Relay.Matches(a))
	require.True(t, g[1].Members.Matches(a))
	require.False(t, g[2].Members.Matches(a))
	require.True(t, g[2].Members.Matches(b))
}

func TestStrictSelectors(t *testing.T) {
	for _, expr := range []string{"domestic", "a", `"!domestic"`, "tag:typo", `"!tag:typo"`} {
		_, err := grouped(t, groupedFleet+"client: { groups: { proxy: { nodes: "+expr+" } } }")
		require.ErrorContains(t, err, "client.groups.proxy.nodes", expr)
	}
	src := strings.Replace(groupedFleet, "address: b.example.org", "address: b.example.org\n    tags: [tag:domestic]", 1)
	f, err := grouped(t, src+"client: { groups: { proxy: { nodes: tag:domestic } } }")
	require.NoError(t, err)
	require.True(t, f.Client.Groups[0].Members.Matches(f.Nodes[0]))
	require.False(t, f.Client.Groups[0].Members.Matches(f.Nodes[1]))
}

func TestInaccessibleGroupNeedsExplicitFallback(t *testing.T) {
	for _, use := range []string{"final: proxy", "rules: [{match: [port:80], via: proxy}]", "dns: { servers: { test: {address: 1.1.1.1, via: proxy} }, final: test }"} {
		src := groupedFleet + "client:\n  groups: { proxy: { nodes: [b] } }\n  " + use + "\n"
		_, err := grouped(t, src)
		require.ErrorContains(t, err, "users.entry: group proxy has no accessible nodes")
		f, err := grouped(t, strings.Replace(src, "nodes: [b] } }", "nodes: [b], fallback: direct } }", 1))
		require.NoError(t, err)
		u, _ := f.User("entry")
		require.Equal(t, "direct", u.ResolveGroup("proxy"))
	}
}

func TestTunnelSocketConflicts(t *testing.T) {
	for _, tc := range []struct {
		field, host string
		port        int
	}{
		{"passthrough", "127.0.0.1", 17001}, {"passthrough", "localhost", 7001},
		{"target", "[::1]", 17001}, {"target", "127.0.0.1", 7001},
	} {
		src := strings.Replace(groupedFleet, "listen_port: 7001", "listen_port: 7001, local_port: 17001", 1)
		addr := fmt.Sprintf("%s:%d", tc.host, tc.port)
		if tc.field == "passthrough" {
			src = strings.Replace(src, "tags: [domestic]", `passthrough: { endpoint.example.org: "`+addr+`" }`, 1)
		} else {
			src = strings.Replace(src, "public_key: a", `public_key: a, target: "`+addr+`"`, 1)
		}
		_, err := grouped(t, src)
		require.ErrorContains(t, err, fmt.Sprintf("port %d already used", tc.port))
		_, err = grouped(t, strings.Replace(src, addr, fmt.Sprintf("other.example.org:%d", tc.port), 1))
		require.NoError(t, err)
	}
}

func TestRelayOnlyUpstreams(t *testing.T) {
	src := strings.Replace(groupedFleet, "default: b", "default: direct", 1)
	f, err := grouped(t, src)
	require.NoError(t, err)
	require.Equal(t, []*Node{f.Nodes[1]}, f.Nodes[0].Upstreams())
	src = strings.Replace(src, "address: b.example.org", "address: b.example.org\n    engine: xray", 1)
	src = strings.Replace(src, "public_key: b", "public_key: b, transports: { xhttp: { path: /p } }", 1)
	_, err = grouped(t, src)
	require.ErrorContains(t, err, "nodes.a.tunnels.b: sing-box cannot dial upstream Reality over xhttp")
}

func TestIndependentValidationErrors(t *testing.T) {
	src := strings.Replace(groupedFleet, "type: frp, listen_port: 7001", "type: unknown, listen_port: 443, local_port: 8444", 1)
	_, err := grouped(t, src+"client: { groups: { proxy: { nodes: [no-a, no-b, b, b] } } }")
	for _, part := range []string{"unknown node \"no-a\"", "unknown node \"no-b\"", "duplicate node \"b\"", "tunnels.b.type", "tunnels.b.listen_port", "tunnels.b.local_port"} {
		require.ErrorContains(t, err, part)
	}
}

func TestSelectorDiagnostics(t *testing.T) {
	_, err := grouped(t, groupedFleet+`
client:
  groups:
    proxy: { nodes: &bad [missing, other, b, b], relay: *bad }
monitor:
  notify:
    ops: { type: webhook, via: *bad }
  reach:
    - { from: *bad, to: *bad }
`)
	require.Error(t, err)
	lines := strings.Split(err.Error(), "\n")
	for _, field := range []string{"client.groups.proxy.nodes", "client.groups.proxy.relay", "monitor.notify.ops.via", "monitor.reach[0].from", "monitor.reach[0].to"} {
		for _, problem := range []string{`unknown node "missing"`, `unknown node "other"`, `duplicate node "b"`} {
			require.Contains(t, lines, field+": "+problem)
		}
	}
}

func TestTunnelDiagnostics(t *testing.T) {
	src := strings.Replace(groupedFleet, "listen_port: 7001", "listen_port: 443", 1)
	src = strings.Replace(src, "    tunnels:", "    tunnels:\n      missing: { type: frp, listen_port: 7002 }", 1)
	cfg, err := config.Parse([]byte(src))
	require.NoError(t, err)
	_, err = Build(cfg, secrets.NewStore(map[string]any{}))
	require.ErrorContains(t, err, "nodes.a.tunnels.b.listen_port:")
	require.ErrorContains(t, err, "nodes.a.tunnels.b: resolve !secret nodes/a/frp/b")
	require.NotContains(t, err.Error(), "nodes/a/frp/missing")
}

func TestGroupedValidation(t *testing.T) {
	for _, tc := range []struct{ old, replace, want string }{
		{"listen_port: 7001", "listen_port: 7001, local_port: 0", "local_port"},
		{"listen_port: 7001", fmt.Sprintf("listen_port: %d", tunnelPort("a", "b")), "already used"},
		{"type: frp", "type: unsupported", "want frp"},
		{"default: b", `default: ""`, "defaults.exits.default"},
		{"default: b", "default: { via: b, users: [both] }", "omit users"},
		{"default: b", "other: { via: b, users: all }", "only default"},
		{"via: direct, users: [both]", "via: direct", "nonempty list"},
		{"nodes: [a]", "nodes: tag:domestic", "cannot unmarshal"},
	} {
		_, err := grouped(t, strings.Replace(groupedFleet, tc.old, tc.replace, 1))
		require.ErrorContains(t, err, tc.want)
	}
	for sel, want := range map[string]string{
		"[]": "empty list", "[b,b]": "duplicate node", "[missing]": "unknown node", `"tag:"`: "want tag", "!tag:near": "quote negated",
	} {
		_, err := grouped(t, groupedFleet+"\nclient:\n  groups:\n    proxy:\n      nodes: "+sel+"\n")
		require.ErrorContains(t, err, want, sel)
	}
}

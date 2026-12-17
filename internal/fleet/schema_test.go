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
	port := a.TunnelTo(b).ProxyPort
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
	require.Equal(t, port, a.TunnelTo(b).ProxyPort)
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

func TestGroupedValidation(t *testing.T) {
	for _, tc := range []struct{ old, replace, want string }{
		{"listen_port: 7001", "listen_port: 7001, local_port: 0", "local_port"},
		{"listen_port: 7001", fmt.Sprintf("listen_port: %d", tunnelPort("a", "b")), "already used"},
		{"type: frp", "type: unsupported", "want frp"},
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

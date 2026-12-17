package fleet

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dfjay/princo/internal/config"
	"github.com/dfjay/princo/internal/secrets"
)

func TestFRP(t *testing.T) {
	cfg, err := config.Parse([]byte(`princo: v1
nodes:
  a:
    address: a.example.org
    reality: &reality { server_name: www.example.org, short_id: abcd, public_key: p }
    exits:
      via-b: { egress: b, users: all }
    frp:
      b: { bind_port: 7000, proxy_port: 17000 }
  b: { address: b.example.org, reality: *reality }
users: { u: {} }
`))
	require.NoError(t, err)
	require.Contains(t, Secrets(cfg), SecretUse{"nodes/a/frp/b", "nodes.a.tunnels.b", SecretPassword})
	f, err := Build(cfg, secrets.AllPlaceholders{})
	require.NoError(t, err)
	a, _ := f.Node("a")
	b, _ := f.Node("b")
	require.Same(t, a.TunnelTo(b), b.FRPClients[0])
	require.Nil(t, b.TunnelTo(a))
	require.Equal(t, []string{"u"}, a.TunnelTo(b).RelayUsers)
	addr, port := a.HopAddress(b)
	require.Equal(t, "127.0.0.1", addr)
	require.Equal(t, 17000, port)
}

func TestFRPInvalid(t *testing.T) {
	cfg, err := config.Parse([]byte(`princo: v1
nodes:
  a:
    address: a.example.org
    reality: &reality { server_name: www.example.org, short_id: abcd, public_key: p }
    frp:
      missing: {}
      a: {}
      b: { bind_port: 7000, proxy_port: 8444 }
      c: { bind_port: 7000, proxy_port: 70000 }
      d: { bind_port: 443, proxy_port: 443 }
      e: {}
  b: { address: b.example.org, reality: *reality }
  c: { address: c.example.org, reality: *reality }
  d: { address: d.example.org, reality: *reality }
  e: { address: e.example.org, hysteria2: { masquerade: https://example.com } }
users: { u: { nodes: [a] } }
`))
	require.NoError(t, err)
	_, err = Build(cfg, secrets.AllPlaceholders{})
	for _, part := range []string{"tunnels.missing: unknown node", "tunnels.a: cannot tunnel to itself", "got 8444", "port 7000 already used", "got 70000", "got 443", "tunnels.e: upstream needs reality", "tunnels.missing.listen_port", "tunnels.a.listen_port", "tunnels.e.listen_port"} {
		require.ErrorContains(t, err, part)
	}
}

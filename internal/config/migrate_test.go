package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMigrateV1(t *testing.T) {
	old := []byte(`princo: v1
defaults: { reality: { server_name: www.example.com }, egress: direct }
nodes:
  ru:
    reality: { private_key: !secret keys/ru }
    hysteria2: {}
    egress: nl
    exits:
      via-home: { egress: nl:home, users: [alice] }
    frp:
      nl: { bind_port: 7001, proxy_port: 17001 }
  nl: { reality: {} }
client:
  groups:
    main: { nodes: "!domestic", relay: domestic }
users:
  alice: { nodes: [ru,nl], client: { groups: { main: { nodes: europe } } } }
monitor:
  reach: [{ from: domestic, to: "!domestic" }]
  notify:
    ops: { type: telegram, via: europe }
secrets: { keys/*: "sops:keys.yaml#*" }
`)
	data, err := Migrate(old)
	require.NoError(t, err)
	again, err := Migrate(data)
	require.NoError(t, err)
	require.Equal(t, string(data), string(again))
	for _, legacy := range []string{"egress:", "frp:", "proxy_port:", "bind_port:"} {
		require.NotContains(t, string(data), legacy)
	}
	cfg, err := Parse(data)
	require.NoError(t, err)
	ru, _ := cfg.Nodes.Get("ru")
	require.Equal(t, "keys/ru", ru.Reality.PrivateKey.SecretPath)
	require.NotNil(t, ru.Hysteria2)
	x, _ := ru.Exits.Get("default")
	require.Equal(t, "nl", x.Via)
	x, _ = ru.Exits.Get("via-home")
	require.Equal(t, "nl:home", x.Via)
	require.Equal(t, []string{"alice"}, x.Users.Names)
	link, _ := ru.Tunnels.Get("nl")
	require.Equal(t, Tunnel{Type: "frp", ListenPort: 7001, LocalPort: new(17001)}, link)
	g, _ := cfg.Client.Groups.Get("main")
	require.Equal(t, "!tag:domestic", g.Nodes.Expr)
	require.Equal(t, "tag:domestic", g.Relay.Expr)
	c, err := cfg.UserClient("alice")
	require.NoError(t, err)
	g, _ = c.Groups.Get("main")
	require.Equal(t, "tag:europe", g.Nodes.Expr)
	require.Equal(t, "tag:domestic", cfg.Monitor.Reach[0].From.Expr)
	require.Equal(t, "!tag:domestic", cfg.Monitor.Reach[0].To.Expr)
	ops, _ := cfg.Monitor.Notify.Get("ops")
	require.Equal(t, "tag:europe", ops.Via.Expr)
	require.Equal(t, "sops:keys.yaml#*", cfg.SecretMappings()[0].Target)
}

func TestMigrateRefusesAmbiguousInput(t *testing.T) {
	for _, node := range []string{
		"reality: {}, protocols: { reality: {} }",
		"egress: direct, exits: { default: warp }",
		"frp: {}, tunnels: {}",
		"exits: { a: { egress: b, via: c } }",
		"protocols: { reality: { unknown: true } }",
		"tunnels: { b: { type: frp, bind_port: 7 } }",
		"exits: { default: { typo: true } }",
	} {
		_, err := Migrate([]byte("princo: v1\nnodes: { a: { " + node + " } }\n"))
		require.Error(t, err, node)
	}
	_, err := Migrate([]byte("princo: v1\n---\nprinco: v1\n"))
	require.ErrorContains(t, err, "more than one YAML document")
}

func TestMergeV1Spellings(t *testing.T) {
	base := []byte(`princo: v1
nodes:
  a:
    reality: { short_id: abcd, public_key: orig }
    egress: b
    frp: { b: { bind_port: 7001, proxy_port: 17001 } }
`)
	overlay := []byte(`princo: v1
nodes:
  a:
    protocols: { reality: { public_key: changed } }
    exits: { default: c }
    tunnels: { b: { listen_port: 7002 } }
`)
	cfg, err := Merge([]File{{Path: "a", Data: base}, {Path: "b", Data: overlay}})
	require.NoError(t, err)
	a, _ := cfg.Nodes.Get("a")
	require.Equal(t, "abcd", a.Reality.ShortID)
	require.Equal(t, "changed", a.Reality.PublicKey)
	x, _ := a.Exits.Get("default")
	require.Equal(t, "c", x.Via)
	link, _ := a.Tunnels.Get("b")
	require.Equal(t, Tunnel{Type: "frp", ListenPort: 7002, LocalPort: new(17001)}, link)
}

package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStrictNodeSchema(t *testing.T) {
	for _, node := range []string{
		"reality: {}",
		"egress: direct",
		"frp: {}",
		"exits: { a: { egress: b } }",
		"protocols: { reality: { unknown: true } }",
		"tunnels: { b: { type: frp, bind_port: 7 } }",
		"exits: { default: { typo: true } }",
	} {
		_, err := Parse([]byte("princo: v1\nnodes: { a: { " + node + " } }\n"))
		require.Error(t, err, node)
	}
}

func TestMergeNodeSettings(t *testing.T) {
	base := []byte(`princo: v1
nodes:
  a:
    protocols: { reality: { short_id: abcd, public_key: orig } }
    exits: { default: b }
    tunnels: { b: { type: frp, listen_port: 7001, local_port: 17001 } }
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

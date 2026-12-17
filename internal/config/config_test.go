package config

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dfjay/princo/internal/secrets"
)

func TestParse_KeepsOrderAndSecrets(t *testing.T) {
	cfg, err := Parse([]byte(`
princo: v1
nodes:
  zz: { address: z.example.com, protocols: { reality: { private_key: !secret keys/zz } } }
  aa: { address: a.example.com }
client:
  groups:
    second: { nodes: tag:b }
    first: { nodes: tag:a }
`))
	require.NoError(t, err)
	require.Equal(t, []string{"zz", "aa"}, cfg.Nodes.Keys())
	require.Equal(t, []string{"second", "first"}, cfg.Client.Groups.Keys())

	zz, _ := cfg.Nodes.Get("zz")
	require.Equal(t, "keys/zz", zz.Reality.PrivateKey.SecretPath)
}

func TestParse_RejectsUnknownFields(t *testing.T) {
	for name, src := range map[string]string{
		"top level":     "princo: v1\nsomething: 1\n",
		"inside a node": "princo: v1\nnodes:\n  a: { adress: x }\n",
		"inside a rule": "princo: v1\ndefaults:\n  rules:\n    - { matches: [port:25] }\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(src))
			require.ErrorContains(t, err, "not found in type")
		})
	}
}

func TestParse_RejectsDuplicateKeys(t *testing.T) {
	_, err := Parse([]byte("princo: v1\nnodes:\n  a: {}\n  a: {}\n"))
	require.ErrorContains(t, err, `duplicate key "a"`)
}

func TestParse_Version(t *testing.T) {
	_, err := Parse([]byte("nodes: {}\n"))
	require.ErrorContains(t, err, "princo: required")
	_, err = Parse([]byte("princo: v9\n"))
	require.ErrorContains(t, err, "unsupported schema version")
}

func TestParse_SecretMappings(t *testing.T) {
	cfg, err := Parse([]byte(`
princo: v1
secrets:
  users/*: sops:../secrets/shared.yaml#vless_uuid_*
  nodes/fr/reality: sops:../secrets/fr.yaml#reality_private_key
`))
	require.NoError(t, err)
	require.Equal(t, []secrets.Mapping{
		{Pattern: "users/*", Target: "sops:../secrets/shared.yaml#vless_uuid_*"},
		{Pattern: "nodes/fr/reality", Target: "sops:../secrets/fr.yaml#reality_private_key"},
	}, cfg.SecretMappings())
}

func TestParse_RuleData(t *testing.T) {
	cfg, err := Parse([]byte("princo: v1\nrule_data: loyalsoldier\n"))
	require.NoError(t, err)
	require.Equal(t, &RuleData{GeoIP: "loyalsoldier", Geosite: "loyalsoldier"}, cfg.RuleData)

	cfg, err = Parse([]byte("princo: v1\nrule_data: { geoip: dbip }\n"))
	require.NoError(t, err)
	require.Equal(t, &RuleData{GeoIP: "dbip"}, cfg.RuleData)

	cfg, err = Parse([]byte("princo: v1\nrule_data: { <<: { geoip: dbip }, geosite: v2fly }\n"))
	require.NoError(t, err)
	require.Equal(t, &RuleData{GeoIP: "dbip", Geosite: "v2fly"}, cfg.RuleData)

	_, err = Parse([]byte("princo: v1\nrule_data: { geoipp: dbip }\n"))
	require.ErrorContains(t, err, "field geoipp not found")
}

func TestParse_SecretTakesPaths(t *testing.T) {
	_, err := Parse([]byte("princo: v1\nusers:\n  a: { uuid: !secret sops:s.yaml#a }\n"))
	require.ErrorContains(t, err, "!secret sops:s.yaml#a: a storage location, not a secret path")
	cfg, err := Parse([]byte("princo: v1\nusers:\n  a: { uuid: !secret shared/uuid }\n"))
	require.NoError(t, err)
	a, _ := cfg.Users.Get("a")
	require.Equal(t, "shared/uuid", a.UUID.SecretPath)
}

func TestParse_AliasesAndMergeKeys(t *testing.T) {
	cfg, err := Parse([]byte(`princo: v1
nodes:
  us: &node { address: us.example.com, exits: { default: warp } }
  de: *node
users:
  <<: { alice: {} }
  bob: {}
secrets:
  <<: { users/*: "sops:s.yaml#uuid_*" }
`))
	require.NoError(t, err)
	require.Equal(t, []string{"us", "de"}, cfg.Nodes.Keys())
	de, _ := cfg.Nodes.Get("de")
	x, _ := de.Exits.Get("default")
	require.Equal(t, "warp", x.Via)
	require.Equal(t, []string{"alice", "bob"}, cfg.Users.Keys(), "merged keys take the place of <<")
	require.Equal(t, []string{"users/*"}, cfg.Secrets.Keys())

	_, err = Parse([]byte("princo: v1\nusers:\n  <<: { alice: { nodez: [] } }\n"))
	require.ErrorContains(t, err, "not found in type", "what a merge key brings in is checked too")
}

func TestParse_BoundsAliasExpansion(t *testing.T) {
	// Each level doubles the one before: 2^30 nodes once resolved.
	doc := "princo: v1\nx0: &a0 [y]\n"
	for i := 1; i <= 30; i++ {
		doc += fmt.Sprintf("x%d: &a%d [*a%d, *a%d]\n", i, i, i-1, i-1)
	}
	_, err := Parse([]byte(doc))
	require.ErrorContains(t, err, "nodes with its aliases resolved")
}

func TestUserClient(t *testing.T) {
	cfg, err := Parse([]byte(`princo: v1
users:
  alice: {}
  router:
    client:
      groups:
        select: { auto: true, default: auto }
      rules:
        - { action: sniff }
      ipv6: false
client:
  groups:
    select: { nodes: "!tag:domestic", default: first }
    ru-select: { nodes: tag:domestic }
  rules:
    - { match: [port:25], action: reject }
  final: select
`))
	require.NoError(t, err)

	alice, err := cfg.UserClient("alice")
	require.NoError(t, err)
	require.Equal(t, cfg.Client, alice, "no client: of their own")

	router, err := cfg.UserClient("router")
	require.NoError(t, err)
	require.Equal(t, []string{"select", "ru-select"}, router.Groups.Keys())
	sel, _ := router.Groups.Get("select")
	require.Equal(t, Group{Nodes: NodeSelector{Expr: "!tag:domestic"}, Default: "auto", Auto: true}, sel)
	require.Equal(t, []Rule{{Action: "sniff"}}, router.Rules, "lists are replaced")
	require.Equal(t, "select", router.Final)
	require.Nil(t, alice.IPv6, "left to the profile")
	require.Equal(t, false, *router.IPv6)
}

func TestUserClient_WithoutClient(t *testing.T) {
	cfg, err := Parse([]byte("princo: v1\nusers:\n  r: { client: { final: direct } }\n"))
	require.NoError(t, err)
	c, err := cfg.UserClient("r")
	require.NoError(t, err)
	require.Equal(t, "direct", c.Final)
}

func TestUserClient_Strict(t *testing.T) {
	_, err := Parse([]byte("princo: v1\nusers:\n  r:\n    client: { finl: direct }\n"))
	require.ErrorContains(t, err, "field finl not found in type config.Client")
}

// tcp has no fields, so tcp: is easily written for tcp: {}; it would
// otherwise decode as a transport left out.
func TestParse_Transports(t *testing.T) {
	cfg, err := Parse([]byte("princo: v1\nnodes:\n  a:\n    protocols:\n      reality:\n        transports: { tcp: {}, grpc: { service_name: s } }\n"))
	require.NoError(t, err)
	a, _ := cfg.Nodes.Get("a")
	require.NotNil(t, a.Reality.Transports.TCP)
	require.Equal(t, "s", a.Reality.Transports.GRPC.ServiceName)
	require.Nil(t, a.Reality.Transports.XHTTP)

	_, err = Parse([]byte("princo: v1\nnodes:\n  a:\n    protocols:\n      reality:\n        transports:\n          tcp:\n          xhttp: { path: /p }\n"))
	require.ErrorContains(t, err, "reality.transports.tcp: write tcp: {} to enable it")
	// As a block whose only line was commented out.
	_, err = Parse([]byte("princo: v1\nnodes:\n  a:\n    protocols:\n      reality:\n        short_id: \"1\"\n        transports:\n"))
	require.ErrorContains(t, err, "reality.transports: has no transports; list them, or leave it out for tcp")
	_, err = Parse([]byte("princo: v1\ndefaults:\n  protocols:\n    reality:\n      transports: { grpc: }\n"))
	require.ErrorContains(t, err, "reality.transports.grpc: write grpc: {} to enable it")
	_, err = Parse([]byte("princo: v1\nnodes:\n  a:\n    protocols:\n      reality:\n        transports: { grpc: { name: s } }\n"))
	require.ErrorContains(t, err, "field name not found")
	_, err = Parse([]byte("princo: v1\nnodes:\n  a:\n    protocols:\n      reality:\n        transports: { quic: {} }\n"))
	require.ErrorContains(t, err, "field quic not found")
}

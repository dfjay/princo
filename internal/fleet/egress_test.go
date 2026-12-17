package fleet

import (
	"strings"
	"testing"
	"uuid"

	"github.com/stretchr/testify/require"

	"github.com/dfjay/princo/internal/config"
	"github.com/dfjay/princo/internal/secrets"
)

const exitConfig = `
proxies:
  home: { type: socks5, address: home.example.com:1080 }
defaults:
  reality: { server_name: www.example.com, short_id: abcd }
nodes:
  a:
    address: a.example.com
    reality: { public_key: pub-a }
    exits:
      us: { egress: proxy:home, users: [u] }
      fast: { egress: warp, users: all }
      hop: { egress: b, users: all }
  b:
    address: b.example.com
    reality: { public_key: pub-b }
    exits:
      us: { egress: proxy:home, users: [u] }
users:
  u: {}
  v: { uuid: other }
client:
  groups:
    main: { exits: [default, us, fast], default: a/reality:us }
  final: main
`

func TestExitAccounts(t *testing.T) {
	values := conventionalSecrets()
	f, err := build(t, exitConfig, values)
	require.NoError(t, err)
	a, _ := f.Node("a")
	b, _ := f.Node("b")
	u, _ := f.User("u")
	v, _ := f.User("v")
	require.NotNil(t, a.Warp)
	require.Equal(t, []string{"u", "v", "chain:a"}, f.RouteAccounts(b)[""])
	require.Contains(t, f.Accounts(b, b.Reality.Transports[0]), Account{Name: "chain:a", UUID: "chain-a"})
	require.Same(t, a.Exits[0].Egress.Proxy, b.Exits[0].Egress.Proxy)
	require.Equal(t, []string{"u.us"}, f.RouteAccounts(a)["us"])
	require.Equal(t, []string{"u.fast", "v.fast"}, f.RouteAccounts(a)["fast"])
	require.Len(t, f.Client.Groups[0].Accounts(v, a), 2)
	require.Len(t, f.Client.Groups[0].Accounts(u, a), 3)
	require.Len(t, u.Accounts(a), 4)
	ids := map[string]bool{}
	for _, user := range f.Users {
		for _, node := range user.Nodes {
			for _, account := range user.Accounts(node)[1:] {
				_, err := uuid.Parse(account.UUID)
				require.NoError(t, err)
				require.False(t, ids[account.UUID])
				ids[account.UUID] = true
			}
		}
	}
	values["users"].(map[string]any)["u"] = "rotated"
	rotated, err := build(t, exitConfig, values)
	require.NoError(t, err)
	after, _ := rotated.Node("a")
	ru, _ := rotated.User("u")
	rv, _ := rotated.User("v")
	require.Equal(t, v.Accounts(a), rv.Accounts(after))
	for _, account := range ru.Accounts(after)[1:] {
		require.False(t, ids[account.UUID])
	}
}

func TestExitErrors(t *testing.T) {
	for _, tc := range []struct{ old, replacement, want string }{
		{"type: socks5", "type: socks4", "want http, https or socks5"},
		{"type: socks5", "type: https, udp: true", "only socks5"},
		{"type: socks5", "type: http, password: test", "auth: true"},
		{"home.example.com:1080", "user:pass@home.example.com:1080", "want host:port"},
		{"proxy:home", "proxy:unknown", "unknown proxy"},
		{"      us:", "      default:", "primary egress"},
		{"users: [u]", "users: []", "nonempty list"},
		{"users: [u]", "users: [missing]", "unknown user"},
		{"users: [u]", "users: [u,u]", "duplicate user"},
		{"  u: {}", "  u: { nodes: [b] }", "no access"},
		{"[default, us, fast]", "[default, missing]", "no selected node"},
		{"[default, us, fast]", "[us]", "no accessible exits"},
		{"[default, us, fast]", "[default]", "group doesn't offer"},
		{"[default, us, fast]", "[us, us]", "duplicate exit"},
		{"egress: b", "egress: a", "can't chain to itself"},
	} {
		t.Run(tc.replacement, func(t *testing.T) {
			_, err := build(t, strings.Replace(exitConfig, tc.old, tc.replacement, 1), conventionalSecrets())
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "user:pass")
		})
	}
}

func TestNamedChainPaths(t *testing.T) {
	cfg, err := config.Parse([]byte(`princo: v1
defaults: { reality: { server_name: www.example.com, short_id: abcd } }
nodes:
  a:
    address: a.example.com
    reality: { public_key: pub-a }
    egress: b:home
    exits:
      same: { egress: b:home, users: all }
      regular: { egress: b, users: all }
      alias: { egress: b:default, users: all }
  b:
    address: b.example.com
    reality: { public_key: pub-b }
    exits:
      home: { egress: direct, users: all }
users:
  u: { nodes: [a] }
`))
	require.NoError(t, err)
	f, err := Build(cfg, secrets.AllPlaceholders{})
	require.NoError(t, err)
	a, _ := f.Node("a")
	b, _ := f.Node("b")
	require.Len(t, a.Egresses(), 2)
	require.Equal(t, []*Node{b}, a.Upstreams())
	require.Equal(t, map[string][]string{"": {"chain:a"}, "home": {"chain:a:home"}}, f.RouteAccounts(b))
	require.Equal(t, []Account{
		{Name: "chain:a:home", Exit: "home", UUID: secrets.Placeholder("nodes/a/chains/b/home")},
		{Name: "chain:a", UUID: secrets.Placeholder("nodes/a/chain")},
	}, f.Accounts(b, b.Reality.Transports[0]))
	var paths []string
	for _, use := range Secrets(cfg) {
		if use.Kind == SecretUUID {
			paths = append(paths, use.Path)
		}
	}
	require.Equal(t, []string{"nodes/a/chains/b/home", "nodes/a/chain", "users/u"}, paths)
}

func TestRealityExitUUIDSpellings(t *testing.T) {
	f, err := build(t, exitConfig, conventionalSecrets())
	require.NoError(t, err)
	n, _ := f.Node("a")
	u, _ := f.User("u")
	id := u.Accounts(n)[1].UUID
	compact := strings.ReplaceAll(id, "-", "")
	for _, spelling := range []string{
		strings.ToUpper(id), compact, "{" + id + "}", "urn:uuid:" + id,
		"{" + compact + "}", "urn:uuid:" + compact,
	} {
		src := strings.Replace(exitConfig, "uuid: other", "uuid: '"+spelling+"'", 1)
		_, err := build(t, src, conventionalSecrets())
		require.ErrorContains(t, err, "nodes.a.protocols.reality: accounts u.us and v on different exits share a UUID")
		require.NotContains(t, err.Error(), spelling)
	}
}

// An entry and an intermediate node can each be running an old bundle.
// The next updated receiver must reject their stale grants even though
// another user still needs both hops.
func TestChainRevocation(t *testing.T) {
	const src = `
defaults: { reality: { server_name: www.example.com, short_id: abcd } }
nodes:
  a:
    address: a.example.com
    reality: { public_key: pub-a }
    exits:
      via: { egress: b, users: [u, v] }
      other: { egress: b, users: [u] }
  b:
    address: b.example.com
    reality: { public_key: pub-b }
    egress: c:paid
  c:
    address: c.example.com
    reality: { public_key: pub-c }
    exits:
      paid: { egress: direct, users: [u, v] }
users:
  u: { nodes: [a,c] }
  v: { nodes: [a,c], uuid: other }
`
	values := conventionalSecrets()
	nodes := values["nodes"].(map[string]any)
	nodes["b"].(map[string]any)["chains"] = map[string]any{"c": map[string]any{"paid": "test-hop-key"}}
	nodes["c"] = map[string]any{"reality": "key-c"}
	hops := func(config string) []string {
		t.Helper()
		f, err := build(t, config, values)
		require.NoError(t, err)
		a, _ := f.Node("a")
		b, _ := f.Node("b")
		c, _ := f.Node("c")
		first, second := a.Exits[0].Egress.Chain, b.Egress.Chain
		require.Equal(t, first, a.Exits[1].Egress.Chain, "aliases share one grant")
		require.Contains(t, f.Accounts(b, b.Reality.Transports[0]), first)
		require.Contains(t, f.Accounts(c, c.Reality.Transports[0]), second)
		return []string{first.UUID, second.UUID}
	}
	before := hops(src)
	require.Equal(t, before, hops(strings.ReplaceAll(src, "[u, v]", "[v, u]")))
	after := hops(strings.ReplaceAll(src, "[u, v]", "[u]"))
	for i, id := range before {
		require.NotEqual(t, id, after[i], "stale credential on hop %d", i)
	}
	require.Equal(t, after, hops(strings.Replace(src, "[u, v]", "[u]", 1)), "narrowing the entry alone revokes transit too")
}

func TestHysteriaExitPasswordCollision(t *testing.T) {
	const src = `
defaults: { acme_email: admin@example.com }
nodes:
  edge:
    address: edge.example.com
    hysteria2: { masquerade: https://www.example.com }
    exits:
      paid: { egress: direct, users: [alice] }
users:
  alice: { uuid: 11111111-2222-4333-8444-555555555555 }
  bob: {}
`
	values := map[string]any{"users": map[string]any{"bob": "other"}}
	f, err := build(t, src, values)
	require.NoError(t, err)
	alice, _ := f.User("alice")
	n, _ := f.Node("edge")
	password := alice.Accounts(n)[1].UUID
	values["users"] = map[string]any{"bob": strings.ReplaceAll(password, "-", "")}
	_, err = build(t, src, values)
	require.NoError(t, err, "Hysteria2 compares exact passwords")
	values["users"] = map[string]any{"bob": password}
	_, err = build(t, src, values)
	require.ErrorContains(t, err, "nodes.edge.protocols.hysteria2: accounts alice.paid and bob on different exits")
	require.NotContains(t, err.Error(), password)
}

func TestNamedChainCredentials(t *testing.T) {
	cfg := strings.Replace(exitConfig, "hop: { egress: b, users: all }", `hop: { egress: b, users: all }
      paid: { egress: b:us, users: [u] }`, 1)
	values := conventionalSecrets()
	values["nodes"].(map[string]any)["a"].(map[string]any)["chains"] = map[string]any{"b": map[string]any{"us": "OTHER"}}
	_, err := build(t, cfg, values)
	require.NoError(t, err, "non-UUID identities are case sensitive")
	for _, tc := range []struct{ id, want string }{
		{"", "nodes.a.exits.paid.via: is empty"},
		{"chain-a", "accounts chain:a and chain:a:us on different exits share a UUID"},
		{"uuid-u", "accounts u and chain:a:us on different exits share a UUID"},
	} {
		values := conventionalSecrets()
		values["nodes"].(map[string]any)["a"].(map[string]any)["chains"] = map[string]any{"b": map[string]any{"us": tc.id}}
		_, err := build(t, cfg, values)
		require.ErrorContains(t, err, tc.want)
		if tc.id != "" {
			require.NotContains(t, err.Error(), tc.id)
		}
	}
}

func TestNamedChainValidation(t *testing.T) {
	const src = `princo: v1
defaults: { reality: { server_name: www.example.com, short_id: abcd } }
nodes:
  a:
    address: a.example.com
    reality: { public_key: pub-a }
    exits:
      hop: { egress: b:via, users: [u] }
      end: { egress: direct, users: [u] }
  b:
    address: b.example.com
    reality: { public_key: pub-b }
    exits:
      via: { egress: c, users: all }
  c:
    address: c.example.com
    reality: { public_key: pub-c }
    egress: a:end
users:
  u: { nodes: [a] }
  v: { nodes: [a] }
`
	for _, tc := range []struct{ old, replacement, want string }{
		{"b:via", "b:via", ""}, // a:hop -> b:via -> c -> a:end terminates.
		{"b:via", "b:missing", `node b has no exit "missing"`},
		{"b:via", `"b:"`, `node b has no exit ""`},
		{"b:via", "b:via:extra", "has no exit"},
		{"b:via", "a:end", "can't chain to itself"},
		{"a:end", "a:hop", "nodes.a.exits.hop.via: chain loops back to a:hop"},
		{"egress: c,", "egress: a:hop,", "chain loops back to b:via"},
		{"b:via, users: [u]", "b:via, users: all", "nodes.a.exits.hop.via: user v is not allowed on upstream exit a:end"},
		{"v: { nodes: [a] }", "v: { nodes: [a, c] }", "nodes.c.exits.default: user v is not allowed on upstream exit a:end"},
	} {
		t.Run(tc.replacement, func(t *testing.T) {
			cfg, err := config.Parse([]byte(strings.Replace(src, tc.old, tc.replacement, 1)))
			require.NoError(t, err)
			_, err = Build(cfg, secrets.AllPlaceholders{})
			if tc.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.want)
			}
		})
	}
}

func TestProxySecrets(t *testing.T) {
	cfg, err := config.Parse([]byte("princo: v1\n" + strings.Replace(exitConfig, "type: socks5", "type: socks5, auth: true, username: !secret shared/login, udp: true", 1)))
	require.NoError(t, err)
	var external []string
	for _, use := range Secrets(cfg) {
		if use.Kind == SecretExternal {
			external = append(external, use.Path)
		}
	}
	require.Equal(t, []string{"shared/login", "proxies/home/password", "nodes/a/warp/private_key", "nodes/a/warp/ipv4", "nodes/a/warp/ipv6"}, external)
	values := conventionalSecrets()
	values["shared"] = map[string]any{"login": "test"}
	values["proxies"] = map[string]any{"home": map[string]any{"password": "example"}}
	f, err := Build(cfg, secrets.NewStore(values))
	require.NoError(t, err)
	n, _ := f.Node("a")
	p := n.Exits[0].Egress.Proxy
	require.True(t, p.UDP)
	require.Equal(t, "test", p.Username)
	require.Equal(t, "example", p.Password)
}

// Package fleettest loads fixture fleets for tests.
package fleettest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/dfjay/princo/internal/config"
	"github.com/dfjay/princo/internal/fleet"
	"github.com/dfjay/princo/internal/secrets"
)

// Load builds the fleet in dir from princo.yaml and the plaintext
// secrets.test.yaml next to it.
func Load(t *testing.T, dir string) *fleet.Fleet {
	t.Helper()
	return load(t, dir, "")
}

// WithExits extends the fixture with the same external proxies on both
// engines, including a named exit through a client-side relay.
func WithExits(t *testing.T, dir string) *fleet.Fleet {
	t.Helper()
	return load(t, dir, `princo: v1
proxies:
  home: { type: socks5, address: home.example.net:1080, auth: true, username: test-login, password: test-pass }
  tls: { type: https, address: tls.example.net:443 }
  plain: { type: http, address: "[2001:db8::1]:3128" }
nodes:
  de:
    rules: &rules
      - { match: [port:25], action: reject }
      - { match: [port:80], action: direct }
    exits: &exits
      home: { egress: proxy:home, users: [alice] }
      secure: { egress: proxy:tls, users: all }
      plain: { egress: proxy:plain, users: all }
      normal: { egress: direct, users: all }
      warp: { egress: warp, users: all }
  fi:
    rules: *rules
    exits:
      <<: *exits
      via-de: { egress: de:warp, users: all }
  us:
    egress: proxy:home
  relay:
    egress: direct
    exits:
      upstream: { egress: de, users: all }
      de-home: { egress: de:home, users: [alice] }
      fi-home: { egress: fi:home, users: [alice] }
users:
  alice: { nodes: [de, fi, relay] }
  bob: { nodes: [de, us, relay] }
client:
  groups:
    select:
      exits: [default, home]
      auto: false
      default: de/reality:home@relay
    paid: { exits: [home], fallback: select }
`)
}

// WithFRP connects relay to de (a chain behind the mux) and us (a
// client relay); the entry can run either engine.
func WithFRP(t *testing.T, dir, engine string) *fleet.Fleet {
	t.Helper()
	return load(t, dir, `princo: v1
nodes:
  relay:
    engine: `+engine+`
    tunnels:
      us: { type: frp, listen_port: 7002, local_port: 17002 }
      de: { type: frp, listen_port: 7001, local_port: 17001 }
`)
}

func load(t *testing.T, dir, overlay string) *fleet.Fleet {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "princo.yaml"))
	require.NoError(t, err)
	files := []config.File{{Path: "princo.yaml", Data: data}}
	if overlay != "" {
		files = append(files, config.File{Path: "overlay", Data: []byte(overlay)})
	}
	cfg, err := config.Merge(files)
	require.NoError(t, err)

	plain, err := os.ReadFile(filepath.Join(dir, "secrets.test.yaml"))
	require.NoError(t, err)
	var values map[string]any
	require.NoError(t, yaml.Unmarshal(plain, &values))

	f, err := fleet.Build(cfg, secrets.NewStore(values))
	require.NoError(t, err)
	return f
}

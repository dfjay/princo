package host

import (
	"encoding/json/v2"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dfjay/princo/internal/fleet"
	"github.com/dfjay/princo/internal/fleet/fleettest"
	"github.com/dfjay/princo/internal/monitor"
	"github.com/dfjay/princo/internal/secrets"
)

func TestFRP(t *testing.T) {
	f := fleettest.WithFRP(t, fixture, fleet.SingBox)
	relay, err := Files(f, "relay")
	require.NoError(t, err)
	again, err := Files(f, "relay")
	require.NoError(t, err)
	require.Equal(t, relay, again)
	require.NotEqual(t, relay["frps-de.crt"], relay["frps-us.crt"])
	var checks monitor.Config
	require.NoError(t, json.Unmarshal(relay[MonitorFile], &checks))
	require.Contains(t, checks.Reach, monitor.Target{Node: "de", Address: "127.0.0.1", Port: 17001, ServerName: f.Nodes[0].Reality.ServerName, TunnelUnit: "princo-frps-de.service"})

	for name, local := range map[string]int{"de": fleet.MuxRealityPort, "us": 443} {
		up, err := Files(f, name)
		require.NoError(t, err)
		require.NotEmpty(t, up["frpc-relay.crt"])
		require.Equal(t, relay["frps-"+name+".crt"], up["frpc-relay.crt"])
		require.NotContains(t, up, "frps-"+name+".key")
		var client, server map[string]any
		require.NoError(t, json.Unmarshal(up["frpc-relay.json"], &client))
		require.NoError(t, json.Unmarshal(relay["frps-"+name+".json"], &server))
		require.Equal(t, server["auth"], client["auth"])
		require.Equal(t, "127.0.0.1", server["proxyBindAddr"])
		require.Equal(t, server["bindPort"], client["serverPort"])
		proxy := client["proxies"].([]any)[0].(map[string]any)
		require.Equal(t, float64(local), proxy["localPort"])
		require.Equal(t, []any{map[string]any{"single": proxy["remotePort"]}}, server["allowPorts"])
	}

	entry, _ := f.Node("relay")
	for _, link := range entry.Tunnels {
		link.Token = secrets.Placeholder("nodes/relay/frp/" + link.Upstream.Name)
	}
	for _, name := range []string{"relay", "us", "de"} {
		p, err := NewPlan(f, name, func(s string) (string, int) { return "sops:test.yaml#" + s, 0 })
		require.NoError(t, err)
		if name == "relay" {
			require.Equal(t, []int{443}, p.TCPPorts)
			require.Equal(t, 7001, p.FRP[0].ListenPort)
			require.Equal(t, 7002, p.FRP[1].ListenPort)
			require.Contains(t, secretPaths(p), "nodes/relay/frp/us")
			require.Contains(t, secretPaths(p), "nodes/relay/frp/de")
		} else {
			require.Equal(t, []int{443}, p.TCPPorts)
			require.Equal(t, []string{"nodes/relay/frp/" + name}, secretPaths(p))
		}
	}
}

func TestFRPVerify(t *testing.T) {
	f := fleettest.WithFRP(t, fixture, fleet.Xray)
	for _, n := range f.Nodes {
		for s := range frpServices(n) {
			t.Run(s.Name, func(t *testing.T) {
				bin, err := exec.LookPath(s.Binary)
				if err != nil {
					t.Skip(s.Binary + " not installed")
				}
				dir := t.TempDir()
				files, err := Files(f, n.Name)
				require.NoError(t, err)
				for _, file := range s.Files {
					require.NoError(t, os.WriteFile(filepath.Join(dir, file), files[file], 0o600))
				}
				cmd := exec.CommandContext(t.Context(), bin, "verify", "-c", s.Config)
				cmd.Dir = dir
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, string(out))
			})
		}
	}
}

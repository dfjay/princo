package engine_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dfjay/princo/internal/fleet"
	"github.com/dfjay/princo/internal/fleet/fleettest"
	"github.com/dfjay/princo/internal/host"
)

// Validate the sidecar configs alongside the engines they connect, on
// both the pinned releases and nixos-unstable.
func TestFRPVerify(t *testing.T) {
	f := fleettest.WithFRP(t, "../../testdata/fleet", fleet.Xray)
	for _, n := range f.Nodes {
		plan, err := host.NewPlan(f, n.Name, func(path string) (string, int) { return "sops:test.yaml#" + path, 0 })
		require.NoError(t, err)
		files, err := host.Files(f, n.Name)
		require.NoError(t, err)
		for _, s := range plan.FRP {
			t.Run(n.Name+"/"+s.Name, func(t *testing.T) {
				bin, err := exec.LookPath(s.Binary)
				if err != nil {
					if os.Getenv("PRINCO_ENGINES") != "" {
						t.Fatal(err)
					}
					t.Skip(s.Binary + " not installed")
				}
				dir := t.TempDir()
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

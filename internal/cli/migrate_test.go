package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMigrate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "princo.yaml")
	src := []byte("princo: v1\nnodes:\n  a: { reality: { private_key: !secret keys/a }, egress: direct }\n")
	require.NoError(t, os.WriteFile(path, src, 0o600))
	out, _, err := runIn(t, dir, "migrate")
	require.NoError(t, err)
	require.Contains(t, out, "protocols:")
	require.Contains(t, out, "!secret keys/a")
	require.Contains(t, out, "default: direct")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, src, data)
	_, _, err = runIn(t, dir, "--config", path, "migrate")
	require.ErrorContains(t, err, "one --config")
}

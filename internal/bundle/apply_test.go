package bundle

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeHost struct {
	*Host
	dir   string
	calls []string
	// fail makes a command fail, by its command line.
	fail map[string]int
}

func newFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { root.Close() })
	h := &fakeHost{dir: dir, fail: map[string]int{}}
	h.Host = &Host{
		Root: root,
		status: func(context.Context, string) (serviceStatus, error) {
			return serviceStatus{enabled: true, active: true}, nil
		},
		Run: func(ctx context.Context, name string, args ...string) error {
			line := strings.Join(append([]string{name}, args...), " ")
			if err := ctx.Err(); err != nil {
				return err
			}
			h.calls = append(h.calls, line)
			if h.fail[line] > 0 {
				h.fail[line]--
				return errors.New(line + " failed")
			}
			return nil
		},
		// Tests can't chown to other groups.
		GroupID: func(string) (int, error) { return os.Getgid(), nil },
	}
	return h
}

func (h *fakeHost) file(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.dir, p))
	require.NoError(t, err)
	return string(data)
}

func (h *fakeHost) mode(t *testing.T, p string) fs.FileMode {
	t.Helper()
	fi, err := os.Stat(filepath.Join(h.dir, p))
	require.NoError(t, err)
	return fi.Mode().Perm()
}

func (h *fakeHost) exists(p string) bool {
	_, err := os.Lstat(filepath.Join(h.dir, p))
	return err == nil
}

const (
	unitFile = "/etc/systemd/system/princo.service"
	config   = "/var/lib/princo/files/sing-box.json"
	page     = "/var/lib/princo/files/subscription/tok/index.html"
	site     = "/etc/nginx/sites-enabled/princo.conf"
)

func node(cfg, html string) *Bundle {
	b := &Bundle{
		Format: Format,
		Node:   "de",
		Dirs:   []Dir{{Path: "/var/lib/princo/files", Mode: 0o751}},
		Files: []File{
			{Path: unitFile, Mode: 0o644, Data: []byte("[Service]\n")},
			{Path: config, Mode: 0o600, Data: []byte(cfg)},
			{Path: site, Mode: 0o644, Data: []byte("server {}\n")},
		},
		Units: []Unit{
			{Name: "nginx.service", Files: []string{site}, Reload: true, Check: []string{"nginx", "-t"}},
			{Name: "princo.service", Files: []string{unitFile, config}},
		},
	}
	if html != "" {
		b.Files = append(b.Files, File{Path: page, Mode: 0o640, Group: "www-data", Data: []byte(html)})
		b.Units[0].Files = append(b.Units[0].Files, page)
	}
	return b
}

func TestApply_Fresh(t *testing.T) {
	h := newFakeHost(t)
	changes, err := h.Apply(t.Context(), node(`{"a":1}`, "<html>"))
	require.NoError(t, err)
	require.Equal(t, []Change{
		{Create, "/var/lib/princo/files/"},
		{Create, unitFile},
		{Create, config},
		{Create, site},
		{Create, page},
	}, changes)
	require.Equal(t, `{"a":1}`, h.file(t, config))
	require.Equal(t, fs.FileMode(0o600), h.mode(t, config))
	require.Equal(t, fs.FileMode(0o640), h.mode(t, page))
	require.Equal(t, fs.FileMode(0o751), h.mode(t, "/var/lib/princo/files"))
	require.Equal(t, []string{
		"systemctl daemon-reload",
		"systemctl enable --quiet nginx.service",
		"systemctl enable --quiet princo.service",
		"nginx -t",
		"systemctl reload-or-restart nginx.service",
		"systemctl restart princo.service",
		"systemctl is-active --quiet nginx.service",
		"systemctl is-active --quiet princo.service",
	}, h.calls)
}

func TestApply_DirParents(t *testing.T) {
	h := newFakeHost(t)
	b := node(`{"a":1}`, "")
	b.Dirs[0].Mode = 0o700
	_, err := h.Apply(t.Context(), b)
	require.NoError(t, err)
	require.Equal(t, fs.FileMode(0o700), h.mode(t, "/var/lib/princo/files"))
	require.Equal(t, fs.FileMode(0o755), h.mode(t, "/var/lib/princo"), "others pass through to the rest of it")
}

func TestApply_Umask(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), node(`{"a":1}`, "<html>"))
	require.NoError(t, err)
	require.Equal(t, fs.FileMode(0o755), h.mode(t, "/var/lib/princo/files/subscription/tok"))
	require.Equal(t, fs.FileMode(0o640), h.mode(t, page))
	require.Equal(t, fs.FileMode(0o600), h.mode(t, StateFile), "the site's paths hold the users' tokens")
}

func TestApply_Unchanged(t *testing.T) {
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), node(`{"a":1}`, "<html>"))
	require.NoError(t, err)
	h.calls = nil

	changes, err := h.Apply(t.Context(), node(`{"a":1}`, "<html>"))
	require.NoError(t, err)
	require.Empty(t, changes)
	require.Equal(t, []string{
		"systemctl enable --quiet nginx.service",
		"systemctl enable --quiet princo.service",
		"systemctl start nginx.service",
		"systemctl start princo.service",
	}, h.calls)
}

func TestApply_ChangedConfig(t *testing.T) {
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), node(`{"a":1}`, "<html>"))
	require.NoError(t, err)
	h.calls = nil

	changes, err := h.Apply(t.Context(), node(`{"a":2}`, "<html>"))
	require.NoError(t, err)
	require.Equal(t, []Change{{Update, config}}, changes)
	require.Equal(t, []string{
		"systemctl enable --quiet nginx.service",
		"systemctl enable --quiet princo.service",
		"systemctl start nginx.service",
		"systemctl restart princo.service",
		"systemctl is-active --quiet princo.service",
	}, h.calls, "no daemon-reload, and nginx's check runs only when its files change")
}

func TestApply_ReloadsUnlessUnitChanged(t *testing.T) {
	reloading := func(cfg, unit string) *Bundle {
		b := node(cfg, "")
		b.Files[0].Data = []byte(unit)
		b.Units[1].Reload = true
		return b
	}
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), reloading(`{"a":1}`, "[Service]\n"))
	require.NoError(t, err)

	h.calls = nil
	_, err = h.Apply(t.Context(), reloading(`{"a":2}`, "[Service]\n"))
	require.NoError(t, err)
	require.Contains(t, h.calls, "systemctl reload-or-restart princo.service", "a new config reloads")

	h.calls = nil
	_, err = h.Apply(t.Context(), reloading(`{"a":2}`, "[Service]\nExecStart=/new\n"))
	require.NoError(t, err)
	require.Contains(t, h.calls, "systemctl restart princo.service", "a new unit restarts: a reload keeps the old process")
}

func TestApply_ModeDrift(t *testing.T) {
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), node(`{"a":1}`, ""))
	require.NoError(t, err)
	require.NoError(t, os.Chmod(filepath.Join(h.dir, config), 0o644))
	require.NoError(t, os.Chmod(filepath.Join(h.dir, "/var/lib/princo/files"), 0o755))

	changes, err := h.Diff(node(`{"a":1}`, ""))
	require.NoError(t, err)
	require.Equal(t, []Change{{Update, "/var/lib/princo/files/"}, {Update, config}}, changes)
	_, err = h.Apply(t.Context(), node(`{"a":1}`, ""))
	require.NoError(t, err)
	require.Equal(t, fs.FileMode(0o600), h.mode(t, config))
	require.Equal(t, fs.FileMode(0o751), h.mode(t, "/var/lib/princo/files"))
}

func TestApply_RemovesDropped(t *testing.T) {
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), node(`{"a":1}`, "<html>"))
	require.NoError(t, err)
	h.calls = nil

	changes, err := h.Apply(t.Context(), node(`{"a":1}`, ""))
	require.NoError(t, err)
	require.Equal(t, []Change{{Remove, page}}, changes)
	require.False(t, h.exists(page))
	require.False(t, h.exists("/var/lib/princo/files/subscription"), "empty directories are pruned")
	require.True(t, h.exists("/var/lib/princo/files"))
}

func TestApply_Partial(t *testing.T) {
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), node(`{"a":1}`, "<html>"))
	require.NoError(t, err)

	partial := &Bundle{
		Format:  Format,
		Node:    "de",
		Partial: true,
		Files:   []File{{Path: site, Mode: 0o644, Data: []byte("server { acme }\n")}},
		Units:   []Unit{{Name: "nginx.service", Files: []string{site}, Reload: true}},
	}
	changes, err := h.Apply(t.Context(), partial)
	require.NoError(t, err)
	require.Equal(t, []Change{{Update, site}}, changes)
	require.True(t, h.exists(page), "a partial bundle removes nothing")

	changes, err = h.Diff(node(`{"a":1}`, ""))
	require.NoError(t, err)
	require.Equal(t, []Change{{Update, site}, {Remove, page}}, changes, "the whole bundle before it is still on record")
}

func TestApply_CheckFails(t *testing.T) {
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), node(`{"a":1}`, "<html>"))
	require.NoError(t, err)
	h.calls = nil
	h.fail["nginx -t"] = 1

	_, err = h.Apply(t.Context(), node(`{"a":2}`, "<html v2>"))
	require.ErrorContains(t, err, "check of nginx.service: nginx -t failed; the old files are back")
	require.Equal(t, `{"a":1}`, h.file(t, config))
	require.Equal(t, "<html>", h.file(t, page))
	require.Equal(t, []string{
		"systemctl enable --quiet nginx.service",
		"systemctl enable --quiet princo.service",
		"nginx -t",
		"systemctl reload-or-restart nginx.service",
		"systemctl restart princo.service",
	}, h.calls)
}

// A directory's mode and group say who reads what is in it: they go back
// with the files.
func TestApply_CheckFailsRestoresDirs(t *testing.T) {
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), node(`{"a":1}`, ""))
	require.NoError(t, err)
	h.fail["nginx -t"] = 1

	b := node(`{"a":1}`, "")
	b.Dirs[0].Mode = 0o700
	b.Files[2].Data = []byte("server { listen 80; }\n")
	_, err = h.Apply(t.Context(), b)
	require.ErrorContains(t, err, "the old files are back")
	require.EqualValues(t, 0o751, h.mode(t, "/var/lib/princo/files"))
}

func TestApply_RestartFails(t *testing.T) {
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), node(`{"a":1}`, ""))
	require.NoError(t, err)
	h.calls = nil
	h.fail["systemctl restart princo.service"] = 1

	_, err = h.Apply(t.Context(), node(`{"bad":true}`, "<html>"))
	require.ErrorContains(t, err, "systemctl restart princo.service failed; the old files are back")
	require.Equal(t, `{"a":1}`, h.file(t, config))
	require.False(t, h.exists(page), "a file the failed apply created is gone")
	require.Equal(t, "systemctl restart princo.service", h.calls[len(h.calls)-1], "the engine runs on the old config again")

	changes, err := h.Diff(node(`{"a":1}`, ""))
	require.NoError(t, err)
	require.Empty(t, changes, "the failed apply left no state behind")
}

func TestApply_StopsAfterRestart(t *testing.T) {
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), node(`{"a":1}`, ""))
	require.NoError(t, err)
	h.calls = nil
	h.fail["systemctl is-active --quiet princo.service"] = 1

	_, err = h.Apply(t.Context(), node(`{"port":"taken"}`, ""))
	require.ErrorContains(t, err, "princo.service stopped after it restarted; see journalctl -u princo.service; the old files are back")
	require.Equal(t, `{"a":1}`, h.file(t, config))
	require.Equal(t, "systemctl restart princo.service", h.calls[len(h.calls)-1])
}

func TestApply_RetireService(t *testing.T) {
	h := newFakeHost(t)
	with := node("{}", "")
	const file = systemdDir + "tunnel.service"
	with.Files = append(with.Files, File{Path: file, Mode: 0o644, Data: []byte("[Service]")})
	with.Units = append(with.Units, Unit{Name: "tunnel.service", Files: []string{file}})
	_, err := h.Apply(t.Context(), with)
	require.NoError(t, err)
	h.calls = nil
	h.fail["systemctl restart princo.service"] = 1
	_, err = h.Apply(t.Context(), node("changed", ""))
	require.Error(t, err)
	require.Equal(t, "systemctl disable --now --quiet tunnel.service", h.calls[0])
	require.Contains(t, h.calls, "systemctl enable --quiet tunnel.service")
	require.Contains(t, h.calls, "systemctl start tunnel.service")
	require.True(t, h.exists(file))

	h.calls = nil
	_, err = h.Apply(t.Context(), node("{}", ""))
	require.NoError(t, err)
	require.Contains(t, h.calls, "systemctl disable --now --quiet tunnel.service")
	require.False(t, h.exists(file))

	h.calls = nil
	h.fail["systemctl is-active --quiet tunnel.service"] = 1
	_, err = h.Apply(t.Context(), with)
	require.Error(t, err)
	require.Contains(t, h.calls, "systemctl disable --now --quiet tunnel.service")
	require.False(t, h.exists(file))
}

func hostWithTunnel(t *testing.T) *fakeHost {
	t.Helper()
	h := newFakeHost(t)
	b := node("old", "")
	files := []string{systemdDir + "tunnel.service", StateDir + "/files/tunnel.json"}
	for _, p := range files {
		b.Files = append(b.Files, File{Path: p, Mode: 0o600, Data: []byte("old")})
	}
	b.Units = append(b.Units, Unit{Name: "tunnel.service", Files: files})
	_, err := h.Apply(t.Context(), b)
	require.NoError(t, err)
	h.calls = nil
	return h
}

func TestInterruptedApplyRetainsOwnership(t *testing.T) {
	for _, keep := range []bool{false, true} {
		h := newFakeHost(t)
		base := node("old", "")
		_, err := h.Apply(t.Context(), base)
		require.NoError(t, err)
		b := node("old", "")
		files := []string{systemdDir + "tunnel.service", StateDir + "/files/tunnel.json"}
		for _, p := range files {
			b.Files = append(b.Files, File{Path: p, Mode: 0o600, Data: []byte("synthetic")})
		}
		b.Units = append(b.Units, Unit{Name: "tunnel.service", Files: files})
		run := h.Run
		h.Run = func(ctx context.Context, name string, args ...string) error {
			err := run(ctx, name, args...)
			if strings.Join(args, " ") == "is-active --quiet tunnel.service" {
				panic("interrupted")
			}
			return err
		}
		require.PanicsWithValue(t, "interrupted", func() { _, _ = h.Apply(t.Context(), b) })
		h.Run = run
		require.Contains(t, h.calls, "systemctl restart tunnel.service")
		st, err := h.loadState()
		require.NoError(t, err)
		require.True(t, st.Pending)
		h.calls = nil
		// A failed retry must not forget the original interrupted apply.
		h.fail["systemctl restart princo.service"] = 1
		_, err = h.Apply(t.Context(), node("retry", ""))
		require.ErrorContains(t, err, "the old files are back")
		retry, err := h.loadState()
		require.NoError(t, err)
		require.Equal(t, st, retry)
		h.calls = nil
		if keep {
			base = b
		}
		_, err = h.Apply(t.Context(), base)
		require.NoError(t, err)
		if keep {
			require.Contains(t, h.calls, "systemctl restart tunnel.service")
		} else {
			require.Contains(t, h.calls, "systemctl disable --now --quiet tunnel.service")
		}
		for _, p := range files {
			require.Equal(t, keep, h.exists(p))
		}
		st, err = h.loadState()
		require.NoError(t, err)
		require.Equal(t, base.inventory(), st)
	}
}

func TestRetireSaveFailureAndStaleState(t *testing.T) {
	h := hostWithTunnel(t)
	b := node("new", "")
	const file = systemdDir + "tunnel.service"
	tmp := filepath.Join(h.dir, StateDir, ".applied.json.princo-new")
	// Fail before any service is stopped if ownership can't be recorded.
	require.NoError(t, os.Mkdir(tmp, 0o700))
	_, err := h.Apply(t.Context(), b)
	require.Error(t, err)
	require.Empty(t, h.calls)
	require.NoError(t, os.Remove(tmp))
	// Fail the final commit, then let rollback restore the prior inventory.
	run := h.Run
	h.Run = func(ctx context.Context, name string, args ...string) error {
		switch strings.Join(args, " ") {
		case "is-active --quiet princo.service":
			require.NoError(t, os.Mkdir(tmp, 0o700))
		case "start tunnel.service":
			require.NoError(t, os.Remove(tmp))
		}
		return run(ctx, name, args...)
	}
	_, err = h.Apply(t.Context(), b)
	h.Run = run
	require.ErrorContains(t, err, "the old files are back")
	require.True(t, h.exists(file))
	require.Contains(t, h.calls, "systemctl start tunnel.service")
	st, err := h.loadState()
	require.NoError(t, err)
	require.False(t, st.Pending)
	_, err = h.Apply(t.Context(), b)
	require.NoError(t, err)
	require.False(t, h.exists(file))

	// An interrupted previous apply may instead have left only the record.
	h = hostWithTunnel(t)
	require.NoError(t, os.Remove(filepath.Join(h.dir, file)))
	h.fail["systemctl disable --now --quiet tunnel.service"] = 1
	_, err = h.Apply(t.Context(), b)
	require.NoError(t, err)
	require.NotContains(t, h.calls, "systemctl disable --now --quiet tunnel.service")

	h = hostWithTunnel(t)
	h.fail["systemctl disable --now --quiet tunnel.service"] = 1
	_, err = h.Apply(t.Context(), b)
	require.ErrorContains(t, err, "disable --now")
	require.True(t, h.exists(file))
}

func timerBundle() *Bundle {
	b := node("old", "")
	files := []string{systemdDir + "job.timer", systemdDir + "job.service"}
	for _, file := range files {
		b.Files = append(b.Files, File{Path: file, Mode: 0o644, Data: []byte("old")})
	}
	b.Units = append(b.Units, Unit{Name: "job.timer", Files: files})
	return b
}

func TestRetireTimer(t *testing.T) {
	h := newFakeHost(t)
	b := timerBundle()
	_, err := h.Apply(t.Context(), b)
	require.NoError(t, err)
	h.calls = nil
	h.status = func(context.Context, string) (serviceStatus, error) {
		return serviceStatus{active: true, enabled: true, runtime: true}, nil
	}
	h.fail["systemctl stop --quiet job.service"] = 1
	_, err = h.Apply(t.Context(), node("new", ""))
	require.ErrorContains(t, err, "stop --quiet job.service")
	require.Equal(t, []string{
		"systemctl disable --now --quiet --runtime job.timer",
		"systemctl stop --quiet job.service",
		"systemctl enable --quiet --runtime job.timer",
		"systemctl start --no-block job.service",
		"systemctl start job.timer",
	}, h.calls)
	_, err = h.Apply(t.Context(), node("new", ""))
	require.NoError(t, err)
	for _, file := range b.Units[len(b.Units)-1].Files {
		require.False(t, h.exists(file))
	}
}

func TestResumePartiallyRemovedTimer(t *testing.T) {
	h := newFakeHost(t)
	b := timerBundle()
	_, err := h.Apply(t.Context(), b)
	require.NoError(t, err)
	st := b.inventory()
	st.Pending = true
	require.NoError(t, h.saveState(st))
	require.NoError(t, h.remove(systemdDir+"job.service"))
	h.status = func(_ context.Context, name string) (serviceStatus, error) {
		require.Equal(t, "job.timer", name)
		return serviceStatus{}, nil
	}
	h.calls = nil
	_, err = h.Apply(t.Context(), node("new", ""))
	require.NoError(t, err)
	require.Contains(t, h.calls, "systemctl disable --now --quiet job.timer")
	require.NotContains(t, h.calls, "systemctl stop --quiet job.service")
	require.False(t, h.exists(systemdDir+"job.timer"))
}

func TestUntrackedTimerRequiresStagedRemoval(t *testing.T) {
	h := newFakeHost(t)
	b := timerBundle()
	_, err := h.Apply(t.Context(), b)
	require.NoError(t, err)
	st := b.inventory()
	st.Units = nil
	require.NoError(t, h.saveState(st))
	h.calls = nil
	_, err = h.Apply(t.Context(), node("new", ""))
	require.ErrorContains(t, err, "deploy once with this timer still configured")
	require.Empty(t, h.calls)
	require.True(t, h.exists(systemdDir+"job.timer"))
	_, err = h.Apply(t.Context(), b)
	require.NoError(t, err)
	_, err = h.Apply(t.Context(), node("new", ""))
	require.NoError(t, err)
	require.Contains(t, h.calls, "systemctl disable --now --quiet job.timer")
}

func TestRollbackOnlyRequeuesInterruptedJobs(t *testing.T) {
	for _, active := range []bool{false, true} {
		h := newFakeHost(t)
		_, err := h.Apply(t.Context(), timerBundle())
		require.NoError(t, err)
		h.calls = nil
		h.status = func(_ context.Context, name string) (serviceStatus, error) {
			return serviceStatus{active: name == "job.service" && active}, nil
		}
		h.fail["systemctl restart princo.service"] = 1
		_, err = h.Apply(t.Context(), node("new", ""))
		require.ErrorContains(t, err, "the old files are back")
		require.Equal(t, active, slices.Contains(h.calls, "systemctl start --no-block job.service"))
		require.NotContains(t, h.calls, "systemctl start job.timer")
	}
}

func TestRetireRestoresOnlyPriorState(t *testing.T) {
	for _, prior := range []serviceStatus{{}, {enabled: true}, {active: true}, {active: true, enabled: true}} {
		h := hostWithTunnel(t)
		h.status = func(context.Context, string) (serviceStatus, error) { return prior, nil }
		h.fail["systemctl restart princo.service"] = 1
		_, err := h.Apply(t.Context(), node("new", ""))
		require.Error(t, err)
		require.Equal(t, prior.enabled, slices.Contains(h.calls, "systemctl enable --quiet tunnel.service"))
		require.Equal(t, prior.active, slices.Contains(h.calls, "systemctl start tunnel.service"))
	}
}

func TestRetirePartialUndo(t *testing.T) {
	for _, obstacle := range []string{config, StateDir + "/files/tunnel.json"} {
		h := hostWithTunnel(t)
		run := h.Run
		h.Run = func(ctx context.Context, name string, args ...string) error {
			if strings.Join(args, " ") == "restart princo.service" {
				p := filepath.Join(h.dir, filepath.Dir(obstacle), "."+filepath.Base(obstacle)+".princo-new")
				require.NoError(t, os.Mkdir(p, 0o700))
				return errors.New("activation failed")
			}
			return run(ctx, name, args...)
		}
		h.fail["systemctl start tunnel.service"] = 1
		_, err := h.Apply(t.Context(), node("new", ""))
		require.ErrorContains(t, err, "activation failed")
		require.ErrorContains(t, err, "putting the old files back")
		if obstacle == config {
			require.ErrorContains(t, err, "systemctl start tunnel.service failed")
		} else {
			require.ErrorContains(t, err, "not restoring tunnel.service")
			require.NotContains(t, h.calls, "systemctl start tunnel.service")
		}
	}
}

func TestApply_Cancelled(t *testing.T) {
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), node(`{"a":1}`, ""))
	require.NoError(t, err)
	h.calls = nil

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	h.Settle = time.Hour
	_, err = h.Apply(ctx, node(`{"a":2}`, ""))
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, `{"a":1}`, h.file(t, config))
	require.Equal(t, []string{"systemctl restart princo.service"}, h.calls, "the rollback runs all the same")
}

func TestApply_Locked(t *testing.T) {
	h := newFakeHost(t)
	unlock, err := h.lock()
	require.NoError(t, err)

	other := newFakeHost(t)
	other.Root = h.Root
	_, err = other.Apply(t.Context(), node(`{"a":1}`, ""))
	require.ErrorContains(t, err, "another princo host apply is running")
	require.False(t, h.exists(config))

	unlock()
	_, err = other.Apply(t.Context(), node(`{"a":1}`, ""))
	require.NoError(t, err)
}

func TestApply_OtherNode(t *testing.T) {
	h := newFakeHost(t)
	_, err := h.Apply(t.Context(), node(`{"a":1}`, ""))
	require.NoError(t, err)
	b := node(`{"a":1}`, "")
	b.Node = "us"
	_, err = h.Apply(t.Context(), b)
	require.ErrorContains(t, err, "this host runs node de, not us")
}

func TestDiff_ChangesNothing(t *testing.T) {
	h := newFakeHost(t)
	changes, err := h.Diff(node(`{"a":1}`, ""))
	require.NoError(t, err)
	require.Len(t, changes, 4)
	require.False(t, h.exists("/var/lib/princo"))
	require.Empty(t, h.calls)
}

func TestApply_RefusesNonRegular(t *testing.T) {
	h := newFakeHost(t)
	require.NoError(t, os.MkdirAll(filepath.Join(h.dir, config), 0o755))
	_, err := h.Apply(t.Context(), node(`{"a":1}`, ""))
	require.ErrorContains(t, err, config+" isn't a regular file")
}

func TestValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*Bundle)
		err  string
	}{
		"format":    {func(b *Bundle) { b.Format = 99 }, "bundle format 99, but this princo applies format 2"},
		"relative":  {func(b *Bundle) { b.Files[0].Path = "etc/x" }, `path "etc/x" isn't absolute and clean`},
		"unclean":   {func(b *Bundle) { b.Files[0].Path = "/etc/../x" }, `path "/etc/../x" isn't absolute and clean`},
		"duplicate": {func(b *Bundle) { b.Files[1].Path = b.Files[0].Path }, unitFile + " appears twice"},
		"mode":      {func(b *Bundle) { b.Files[0].Mode = 0o4755 }, "only permission bits"},
		"unit file": {func(b *Bundle) { b.Units[1].Files = []string{"/nope"} }, "unit princo.service runs from /nope, which the bundle lacks"},
	} {
		t.Run(name, func(t *testing.T) {
			b := node(`{}`, "")
			tc.edit(b)
			require.ErrorContains(t, b.validate(), tc.err)
		})
	}
}

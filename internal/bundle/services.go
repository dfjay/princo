package bundle

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"path"
	"slices"
	"strings"
)

type serviceStatus struct {
	active, enabled, runtime bool
}

type retiredService struct {
	Unit
	serviceStatus
	interrupted string // running job of a retired timer
}

// Query both properties rather than treating an error from is-active or
// is-enabled as proof that an operator stopped or disabled the service.
func systemdStatus(ctx context.Context, name string) (serviceStatus, error) {
	out, err := exec.CommandContext(ctx, "systemctl", "show", "-p", "ActiveState", "-p", "UnitFileState", name).Output()
	if err != nil {
		return serviceStatus{}, fmt.Errorf("inspect %s: %w", name, err)
	}
	var active, enabled string
	for line := range strings.Lines(string(out)) {
		key, val, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "ActiveState":
			active = val
		case "UnitFileState":
			enabled = val
		}
	}
	if active == "" || enabled == "" {
		return serviceStatus{}, fmt.Errorf("incomplete systemd state for %s", name)
	}
	return serviceStatus{
		active:  active == "active" || active == "activating" || active == "reloading",
		enabled: enabled == "enabled" || enabled == "enabled-runtime",
		runtime: enabled == "enabled-runtime",
	}, nil
}

func (h *Host) disable(ctx context.Context, u Unit, prior *retiredService) error {
	args := []string{"disable", "--now", "--quiet"}
	if prior != nil && prior.runtime {
		args = append(args, "--runtime")
	}
	if err := h.Run(ctx, "systemctl", append(args, u.Name)...); err != nil {
		return err
	}
	// Stopping a timer leaves its in-flight job running. Only touch a
	// companion service whose definition the bundle also manages.
	if base, ok := strings.CutSuffix(u.Name, ".timer"); ok && slices.Contains(u.Files, systemdDir+base+".service") {
		job := base + ".service"
		// An interrupted retirement may have removed the stopped job's
		// definition before removing the timer. It has no UnitFileState.
		if _, err := h.Root.Lstat(rel(systemdDir + job)); errors.Is(err, fs.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		if prior != nil {
			status, err := h.status(ctx, job)
			if err != nil {
				return err
			}
			if !status.active {
				return nil
			}
			prior.interrupted = job
		}
		return h.Run(ctx, "systemctl", "stop", "--quiet", job)
	}
	return nil
}

func (h *Host) restoreServices(ctx context.Context, services []retiredService, failed map[string]bool) error {
	var errs []error
	for _, s := range services {
		if !s.enabled && !s.active && s.interrupted == "" {
			continue
		}
		if err := h.restored(s.Files, failed); err != nil {
			errs = append(errs, fmt.Errorf("not restoring %s: %w", s.Name, err))
			continue
		}
		if s.enabled {
			args := []string{"enable", "--quiet"}
			if s.runtime {
				args = append(args, "--runtime")
			}
			errs = append(errs, h.Run(ctx, "systemctl", append(args, s.Name)...))
		}
		if s.interrupted != "" {
			// Requeue the oneshot without waiting for a full renewal or
			// monitor run. Do not enable the companion at boot.
			errs = append(errs, h.Run(ctx, "systemctl", "start", "--no-block", s.interrupted))
		}
		if s.active {
			errs = append(errs, h.Run(ctx, "systemctl", "start", s.Name))
		}
	}
	return errors.Join(errs...)
}

func (h *Host) restored(files []string, failed map[string]bool) error {
	for _, file := range files {
		for p := file; p != "/" && p != "."; p = path.Dir(p) {
			if failed[p] {
				return fmt.Errorf("failed to restore %s", p)
			}
		}
		info, err := h.Root.Lstat(rel(file))
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return &fs.PathError{Op: "restore", Path: file, Err: fs.ErrInvalid}
		}
	}
	return nil
}

package deploy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
)

// A separate SSH channel holds the host lock from probe through cleanup,
// including the gaps between host apply invocations. EOF releases the lock;
// disconnects don't leave a stale lock file that needs manual removal.
const lockScript = `set -eu
exec 9>/run/princo-deploy.lock
flock -n 9 || { echo 'another princo deploy is running on this host' >&2; exit 1; }
printf L
cat >/dev/null
`

func (d *Deployer) locked(ctx context.Context, fn func(context.Context) error) error {
	// An OS pipe lets ssh exit before reading stdin (e.g. a busy lock)
	// without a blocked os/exec copy goroutine.
	in, release, err := os.Pipe()
	if err != nil {
		return err
	}
	defer in.Close()
	ready, signal := io.Pipe()
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		err := d.Remote.Run(ctx, lockScript, in, signal)
		cancel()
		_ = signal.CloseWithError(err)
		done <- err
	}()
	var marker [1]byte
	_, err = io.ReadFull(ready, marker[:])
	_ = ready.Close()
	if err != nil || marker[0] != 'L' {
		_ = release.Close()
		return fmt.Errorf("acquire remote deploy lock: %w", errors.Join(errors.New("lock not granted"), <-done))
	}
	err = fn(work)
	if work.Err() != nil {
		err = errors.Join(err, fmt.Errorf("lost remote deploy lock: %w", work.Err()))
	}
	_ = release.Close()
	return errors.Join(err, <-done)
}

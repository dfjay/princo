package deploy

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

type deployLockRemote struct {
	held chan struct{}
	lost chan struct{}
}

func (r deployLockRemote) Run(_ context.Context, script string, in io.Reader, out io.Writer) error {
	if script != lockScript {
		return errors.New("unexpected script")
	}
	select {
	case r.held <- struct{}{}:
		defer func() { <-r.held }()
	default:
		return errors.New("busy")
	}
	if _, err := io.WriteString(out, "L"); err != nil {
		return err
	}
	if r.lost != nil {
		<-r.lost
		return errors.New("connection closed")
	}
	_, err := io.Copy(io.Discard, in)
	return err
}

func TestDeployLockLostCancelsWork(t *testing.T) {
	lost := make(chan struct{})
	d := Deployer{Remote: deployLockRemote{held: make(chan struct{}, 1), lost: lost}}
	err := d.locked(t.Context(), func(ctx context.Context) error {
		close(lost)
		<-ctx.Done()
		return ctx.Err()
	})
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorContains(t, err, "lost remote deploy lock")
	require.ErrorContains(t, err, "connection closed")
}

func TestDeployLock(t *testing.T) {
	require.NoError(t, exec.CommandContext(t.Context(), "sh", "-n", "-c", lockScript).Run())
	d := Deployer{Remote: deployLockRemote{held: make(chan struct{}, 1)}}
	failed := errors.New("operation failed")
	err := d.locked(t.Context(), func(ctx context.Context) error {
		err := d.locked(ctx, func(context.Context) error {
			t.Fatal("a concurrent deploy reached the host")
			return nil
		})
		require.ErrorContains(t, err, "busy")
		return failed
	})
	require.ErrorIs(t, err, failed)
	require.NoError(t, d.locked(t.Context(), func(context.Context) error { return nil }))
}

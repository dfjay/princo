package bundle

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// StateDir is princo's directory on a host. Removing a file prunes the
// directories it leaves empty, up to StateDir.
const StateDir = "/var/lib/princo"

// StateFile records ownership, including creations during an unfinished apply.
const StateFile = StateDir + "/applied.json"

const systemdDir = "/etc/systemd/system/"

type Op byte

const (
	Create Op = '+'
	Update Op = '~'
	Remove Op = '-'
)

// Change is a file or directory, whose path ends in a slash, that an
// apply creates, updates or removes.
type Change struct {
	Op   Op
	Path string
}

func (c Change) String() string { return string(c.Op) + " " + c.Path }

// Host applies bundles to a file tree, "/" on a real host.
type Host struct {
	Root *os.Root
	// Run runs systemctl and the units' checks.
	Run func(ctx context.Context, name string, args ...string) error
	// GroupID resolves a group name; "" is root.
	GroupID func(name string) (int, error)
	// Settle is how long restarted units must stay up.
	Settle time.Duration
	status func(context.Context, string) (serviceStatus, error)
}

func NewHost() (*Host, error) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	return &Host{Root: root, Run: run, GroupID: groupID, status: systemdStatus, Settle: 3 * time.Second}, nil
}

func run(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w\n%s", strings.Join(append([]string{name}, args...), " "), err, bytes.TrimSpace(out))
	}
	return nil
}

func groupID(name string) (int, error) {
	if name == "" {
		return 0, nil
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(g.Gid)
}

type state struct {
	Node  string   `json:"node"`
	Files []string `json:"files"`
	// Only units installed and enabled by this bundle, not e.g. nginx.
	Units   []Unit `json:"units,omitempty"`
	Pending bool   `json:"pending,omitzero"`
}

// entry is a regular file's content and attributes, or its absence.
type entry struct {
	exists bool
	data   []byte
	mode   fs.FileMode
	gid    int
}

func (e entry) equal(o entry) bool {
	return e.exists == o.exists && bytes.Equal(e.data, o.data) && e.mode == o.mode && e.gid == o.gid
}

type fileChange struct {
	path     string
	old, new entry
}

// dirChange is a directory that was there, with the attributes it had.
type dirChange struct {
	path string
	mode fs.FileMode
	gid  int
}

type prepared struct {
	prior   state
	changes []Change
	retire  []Unit
	files   []fileChange
	dirs    []dirChange
}

// Diff is what Apply would change, without changing anything.
func (h *Host) Diff(b *Bundle) ([]Change, error) {
	p, err := h.prepare(b)
	if err != nil {
		return nil, err
	}
	return p.changes, nil
}

// Apply writes b, removes the files of the last apply that b lacks, and
// restarts the units whose files changed; it starts the others. When a
// check or a restart fails, the old files and the directories' old modes
// and groups go back, and the units restart on them.
func (h *Host) Apply(ctx context.Context, b *Bundle) ([]Change, error) {
	if err := b.validate(); err != nil {
		return nil, err
	}
	unlock, err := h.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	p, err := h.prepare(b)
	if err != nil {
		return nil, err
	}
	for _, d := range b.Dirs {
		if err := h.makeDir(d); err != nil {
			return nil, errors.Join(err, h.undo(nil, p.dirs, nil))
		}
	}
	// Record ownership before writing files or activating services. A killed
	// process cannot run undo, so the next full apply must reconcile both sets.
	var next state
	if !b.Partial {
		next = b.inventory()
	}
	journal := !b.Partial && len(p.files) > 0
	if journal {
		if err := h.saveState(p.pending(next)); err != nil {
			return nil, errors.Join(err, h.undo(nil, p.dirs, nil))
		}
	}
	// Free ports before replacements start.
	rollback := context.WithoutCancel(ctx)
	var retired []retiredService
	created := map[string]bool{}
	undo := func(files []fileChange, changed map[string]bool) error {
		failed := map[string]bool{}
		err := h.undo(files, p.dirs, failed)
		if err == nil && changed != nil {
			err = h.restart(rollback, b.Units, changed, created)
		} else if err != nil {
			err = errors.Join(fmt.Errorf("putting the old files back: %w", err), h.daemonReload(rollback, changed))
		}
		err = errors.Join(err, h.restoreServices(rollback, retired, failed))
		if err == nil && journal {
			err = h.saveState(p.prior)
		}
		return err
	}
	for _, u := range p.retire {
		status, err := h.status(ctx, u.Name)
		if err != nil {
			return nil, errors.Join(err, undo(nil, nil))
		}
		retired = append(retired, retiredService{Unit: u, serviceStatus: status})
		if err := h.disable(ctx, u, &retired[len(retired)-1]); err != nil {
			return nil, errors.Join(err, undo(nil, nil))
		}
	}
	changed := map[string]bool{}
	for i, fc := range p.files {
		if err := h.put(fc.path, fc.new); err != nil {
			return nil, errors.Join(err, undo(p.files[:i], nil))
		}
		changed[fc.path] = true
		if !fc.old.exists {
			created[fc.path] = true
		}
	}
	if p.prior.Pending && !b.Partial {
		// Equal bytes do not imply the running process loaded them.
		for _, u := range b.Units {
			for _, f := range u.Files {
				changed[f] = true
			}
		}
	}
	err = h.activate(ctx, b.Units, changed)
	if err == nil && !b.Partial {
		err = h.saveState(next)
	}
	if err != nil {
		for _, u := range b.Units {
			if created[systemdDir+u.Name] {
				err = errors.Join(err, h.disable(rollback, u, nil))
			}
		}
		if rerr := undo(p.files, changed); rerr != nil {
			return nil, errors.Join(err, rerr)
		}
		return nil, fmt.Errorf("%w; the old files are back", err)
	}
	return p.changes, nil
}

func (h *Host) prepare(b *Bundle) (*prepared, error) {
	if err := b.validate(); err != nil {
		return nil, err
	}
	st, err := h.loadState()
	if err != nil {
		return nil, err
	}
	if st.Node != "" && st.Node != b.Node {
		return nil, OtherNodeError(st.Node, b.Node)
	}

	p := &prepared{prior: st}
	for _, d := range b.Dirs {
		gid, err := h.GroupID(d.Group)
		if err != nil {
			return nil, fmt.Errorf("%s: group %s: %w", d.Path, d.Group, err)
		}
		fi, err := h.Root.Lstat(rel(d.Path))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			p.changes = append(p.changes, Change{Create, d.Path + "/"})
		case err != nil:
			return nil, err
		case !fi.IsDir():
			return nil, fmt.Errorf("%s isn't a directory", d.Path)
		case fi.Mode().Perm() != d.Mode || gidOf(fi) != gid:
			p.changes = append(p.changes, Change{Update, d.Path + "/"})
			p.dirs = append(p.dirs, dirChange{d.Path, fi.Mode().Perm(), gidOf(fi)})
		}
	}

	wanted := map[string]bool{}
	for _, f := range b.Files {
		wanted[f.Path] = true
		gid, err := h.GroupID(f.Group)
		if err != nil {
			return nil, fmt.Errorf("%s: group %s: %w", f.Path, f.Group, err)
		}
		want := entry{exists: true, data: f.Data, mode: f.Mode, gid: gid}
		old, err := h.read(f.Path)
		if err != nil {
			return nil, err
		}
		if old.equal(want) {
			continue
		}
		op := Update
		if !old.exists {
			op = Create
		}
		p.changes = append(p.changes, Change{op, f.Path})
		p.files = append(p.files, fileChange{f.Path, old, want})
	}
	if b.Partial {
		return p, nil
	}
	for _, u := range st.Units {
		file := systemdDir + u.Name
		if wanted[file] {
			continue
		}
		// A preceding interrupted apply may already have removed it.
		if _, err := h.Root.Lstat(rel(file)); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		p.retire = append(p.retire, u)
	}
	for _, f := range st.Files {
		if wanted[f] {
			continue
		}
		old, err := h.read(f)
		if err != nil {
			return nil, err
		}
		if old.exists {
			// A files-only inventory doesn't tell us which jobs to stop.
			// Refuse to orphan a timer; recording a retained one is safe.
			if name, ok := strings.CutPrefix(f, systemdDir); ok && strings.HasSuffix(name, ".timer") &&
				!slices.ContainsFunc(st.Units, func(u Unit) bool { return u.Name == name }) {
				return nil, fmt.Errorf("cannot remove %s without unit inventory: deploy once with this timer still configured before removing it", name)
			}
			p.changes = append(p.changes, Change{Remove, f})
			p.files = append(p.files, fileChange{f, old, entry{}})
		}
	}
	return p, nil
}

func (h *Host) activate(ctx context.Context, units []Unit, changed map[string]bool) error {
	if err := h.daemonReload(ctx, changed); err != nil {
		return err
	}
	for _, u := range units {
		if err := h.Run(ctx, "systemctl", "enable", "--quiet", u.Name); err != nil {
			return err
		}
	}
	for _, u := range units {
		if touched(u, changed) && len(u.Check) > 0 {
			if err := h.Run(ctx, u.Check[0], u.Check[1:]...); err != nil {
				return fmt.Errorf("check of %s: %w", u.Name, err)
			}
		}
	}
	var restarted []Unit
	for _, u := range units {
		var err error
		if touched(u, changed) {
			err = h.restartUnit(ctx, u, changed)
			restarted = append(restarted, u)
		} else {
			err = h.Run(ctx, "systemctl", "start", u.Name)
		}
		if err != nil {
			return err
		}
	}
	if len(restarted) == 0 {
		return nil
	}
	// A unit that fails to bind its ports exits after systemctl returns.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(h.Settle):
	}
	for _, u := range restarted {
		if h.Run(ctx, "systemctl", "is-active", "--quiet", u.Name) != nil {
			return fmt.Errorf("%s stopped after it restarted; see journalctl -u %s", u.Name, u.Name)
		}
	}
	return nil
}

// restart brings the units whose files changed back onto the old files.
func (h *Host) restart(ctx context.Context, units []Unit, changed, created map[string]bool) error {
	errs := []error{h.daemonReload(ctx, changed)}
	for _, u := range units {
		if !created[systemdDir+u.Name] && touched(u, changed) {
			errs = append(errs, h.restartUnit(ctx, u, changed))
		}
	}
	return errors.Join(errs...)
}

// restartUnit reloads u if it can, unless its unit file changed: a reload
// keeps the old process, binary and command line.
func (h *Host) restartUnit(ctx context.Context, u Unit, changed map[string]bool) error {
	if u.Reload && !changed[path.Join(systemdDir, u.Name)] {
		return h.Run(ctx, "systemctl", "reload-or-restart", u.Name)
	}
	return h.Run(ctx, "systemctl", "restart", u.Name)
}

func (h *Host) daemonReload(ctx context.Context, changed map[string]bool) error {
	for p := range changed {
		if strings.HasPrefix(p, systemdDir) {
			return h.Run(ctx, "systemctl", "daemon-reload")
		}
	}
	return nil
}

func touched(u Unit, changed map[string]bool) bool {
	for _, f := range u.Files {
		if changed[f] {
			return true
		}
	}
	return false
}

// undo keeps going after failures. Only services depending on a failed
// file or parent directory must be excluded from recovery.
func (h *Host) undo(files []fileChange, dirs []dirChange, failed map[string]bool) error {
	var errs []error
	record := func(p string, err error) {
		if err == nil {
			return
		}
		if failed != nil {
			failed[p] = true
		}
		errs = append(errs, err)
	}
	for _, fc := range slices.Backward(files) {
		record(fc.path, h.put(fc.path, fc.old))
	}
	for _, d := range dirs {
		record(d.path, h.Root.Chmod(rel(d.path), d.mode))
		record(d.path, h.Root.Chown(rel(d.path), -1, d.gid))
	}
	return errors.Join(errs...)
}

func (h *Host) read(p string) (entry, error) {
	fi, err := h.Root.Lstat(rel(p))
	if errors.Is(err, fs.ErrNotExist) {
		return entry{}, nil
	}
	if err != nil {
		return entry{}, err
	}
	if !fi.Mode().IsRegular() {
		return entry{}, fmt.Errorf("%s isn't a regular file", p)
	}
	data, err := h.Root.ReadFile(rel(p))
	if err != nil {
		return entry{}, err
	}
	return entry{exists: true, data: data, mode: fi.Mode().Perm(), gid: gidOf(fi)}, nil
}

// put writes e to p, or removes p when e doesn't exist.
func (h *Host) put(p string, e entry) error {
	if !e.exists {
		return h.remove(p)
	}
	r := rel(p)
	if err := h.mkdirs(path.Dir(r)); err != nil {
		return err
	}
	tmp := path.Join(path.Dir(r), "."+path.Base(r)+".princo-new")
	f, err := h.Root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(e.data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = h.Root.Chmod(tmp, e.mode)
	}
	if err == nil {
		err = h.Root.Chown(tmp, -1, e.gid)
	}
	if err == nil {
		err = h.Root.Rename(tmp, r)
	}
	if err != nil {
		_ = h.Root.Remove(tmp)
		return fmt.Errorf("write %s: %w", p, err)
	}
	return nil
}

func (h *Host) remove(p string) error {
	if err := h.Root.Remove(rel(p)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for dir := path.Dir(p); strings.HasPrefix(dir, StateDir+"/"); dir = path.Dir(dir) {
		if h.Root.Remove(rel(dir)) != nil {
			break
		}
	}
	return nil
}

func (h *Host) makeDir(d Dir) error {
	gid, err := h.GroupID(d.Group)
	if err != nil {
		return err
	}
	r := rel(d.Path)
	if err := h.mkdirs(path.Dir(r)); err != nil {
		return err
	}
	if err := h.Root.Mkdir(r, d.Mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := h.Root.Chmod(r, d.Mode); err != nil {
		return err
	}
	return h.Root.Chown(r, -1, gid)
}

// lock keeps other applies off the host until unlock.
func (h *Host) lock() (unlock func(), err error) {
	if err := h.mkdirs(rel(StateDir)); err != nil {
		return nil, err
	}
	f, err := h.Root.OpenFile(rel(StateDir+"/apply.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("another princo host apply is running on this host")
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}

// mkdirs makes dir and its missing parents 0755, whatever the umask.
func (h *Host) mkdirs(dir string) error {
	if _, err := h.Root.Lstat(dir); err == nil {
		return nil
	}
	if err := h.mkdirs(path.Dir(dir)); err != nil {
		return err
	}
	if err := h.Root.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return h.Root.Chmod(dir, 0o755)
}

func (h *Host) loadState() (state, error) {
	var st state
	data, err := h.Root.ReadFile(rel(StateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("%s: %w", StateFile, err)
	}
	return st, nil
}

func (b *Bundle) inventory() state {
	st := state{Node: b.Node, Files: make([]string, len(b.Files))}
	for i, f := range b.Files {
		st.Files[i] = f.Path
	}
	for _, u := range b.Units {
		if slices.Contains(u.Files, systemdDir+u.Name) {
			st.Units = append(st.Units, Unit{Name: u.Name, Files: u.Files})
		}
	}
	return st
}

// pending retains prior ownership and claims only paths this apply creates.
// Do not claim an unrelated existing file before successfully adopting it.
func (p *prepared) pending(next state) state {
	st := p.prior
	st.Node, st.Pending = next.Node, true
	owned := make(map[string]bool, len(st.Files))
	for _, f := range st.Files {
		owned[f] = true
	}
	for _, fc := range p.files {
		if !fc.old.exists && !owned[fc.path] {
			st.Files = append(st.Files, fc.path)
			owned[fc.path] = true
		}
	}
	for _, u := range next.Units {
		if owned[systemdDir+u.Name] && !slices.ContainsFunc(st.Units, func(old Unit) bool { return old.Name == u.Name }) {
			st.Units = append(st.Units, u)
		}
	}
	return st
}

func (h *Host) saveState(st state) error {
	if st.Node == "" {
		return h.remove(StateFile)
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	gid, err := h.GroupID("")
	if err != nil {
		return err
	}
	// The site's paths hold the users' tokens.
	return h.put(StateFile, entry{exists: true, data: append(data, '\n'), mode: 0o600, gid: gid})
}

// OtherNodeError refuses to put node on a host that runs another.
func OtherNodeError(running, node string) error {
	return fmt.Errorf("this host runs node %s, not %s; remove %s to put another node here", running, node, StateFile)
}

// rel is p for os.Root, which takes no absolute paths.
func rel(p string) string { return strings.TrimPrefix(p, "/") }

func gidOf(fi fs.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Gid)
	}
	return -1
}

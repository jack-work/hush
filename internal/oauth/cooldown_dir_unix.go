//go:build !windows

package oauth

import (
	"fmt"
	"io/fs"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

type cooldownDir struct {
	f     *os.File
	owner int
}

func openCooldownDir(path string, owner int) (*cooldownDir, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	d := &cooldownDir{f: os.NewFile(uintptr(fd), path), owner: owner}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		d.close()
		return nil, &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	if int(st.Uid) != owner {
		d.close()
		return nil, fmt.Errorf("%s belongs to uid %d, not %d: remove it, or give it back with chown", path, st.Uid, owner)
	}
	if mode := uint32(st.Mode) & 0o777; mode&0o077 != 0 {
		d.close()
		return nil, fmt.Errorf("%s has mode %04o, which others can use", path, mode)
	}
	return d, nil
}

func (d *cooldownDir) close() { d.f.Close() }

func (d *cooldownDir) list() ([]cooldownEntry, error) {
	names, err := d.f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	out := make([]cooldownEntry, 0, len(names))
	for _, name := range names {
		e := cooldownEntry{name: name}
		var st unix.Stat_t
		if err := unix.Fstatat(int(d.f.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		e.ours = d.plain(&st)
		e.changed = time.Unix(st.Mtim.Unix())
		out = append(out, e)
	}
	return out, nil
}

func (d *cooldownDir) plain(st *unix.Stat_t) bool {
	return uint32(st.Mode)&unix.S_IFMT == unix.S_IFREG && int(st.Uid) == d.owner
}

func (d *cooldownDir) ours(name string) bool {
	var st unix.Stat_t
	return unix.Fstatat(int(d.f.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && d.plain(&st)
}

func (d *cooldownDir) create(name, content string, changed time.Time) error {
	fd, err := unix.Openat(int(d.f.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return &fs.PathError{Op: "create", Path: name, Err: err}
	}
	defer unix.Close(fd)
	if content != "" {
		_, _ = unix.Write(fd, []byte(content))
	}
	stamp := unix.NsecToTimeval(changed.UnixNano())
	return unix.Futimes(fd, []unix.Timeval{stamp, stamp})
}

func (d *cooldownDir) remove(name string) {
	_ = unix.Unlinkat(int(d.f.Fd()), name, 0)
}
